// Command pts-worker runs one PTS Library media job inside GitHub Actions.
// It never logs source URLs or credentials.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ptslibrary/internal/media"
	"ptslibrary/internal/netsafe"
	"ptslibrary/internal/ziprange"
)

const maxDownload = 100 << 30

type config struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Title       string    `json:"title"`
	Year        int       `json:"year"`
	Destination string    `json:"destination"`
	Generation  int64     `json:"generation"`
	Status      string    `json:"status"`
	Episodes    []episode `json:"episodes"`
}

type episode struct {
	Season      int                 `json:"season"`
	Episode     int                 `json:"episode"`
	Title       string              `json:"title"`
	SourceURL   string              `json:"sourceUrl"`
	SourceName  string              `json:"sourceName"`
	SourceBytes int64               `json:"sourceBytes"`
	Audio       []media.AudioStream `json:"audio"`
}

type worker struct {
	base   string
	token  string
	jobID  string
	client *http.Client
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "worker failed:", err)
		os.Exit(1)
	}
}

func run() error {
	jobID := strings.TrimSpace(os.Getenv("PTS_JOB_ID"))
	token := strings.TrimSpace(os.Getenv("PTS_WORKER_TOKEN"))
	base := strings.TrimSuffix(strings.TrimSpace(os.Getenv("PTS_CALLBACK_URL")), "/")
	if len(jobID) != 32 || !isHex(jobID) {
		return errors.New("invalid job identifier")
	}
	if len(token) < 24 || len(token) > 128 {
		return errors.New("worker token is missing")
	}
	if !strings.HasPrefix(base, "https://") {
		return errors.New("callback URL must use HTTPS")
	}
	client, err := httpClient()
	if err != nil {
		return err
	}
	w := &worker{base: base, token: token, jobID: jobID, client: client}
	job, err := w.fetchJob()
	if err != nil {
		return err
	}
	if job.ID != jobID || job.Generation < 1 {
		return errors.New("job configuration is invalid")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Hour+30*time.Minute)
	defer cancel()
	if job.Status == "probing" {
		if err := w.probeAll(ctx, job); err != nil {
			w.fail(ctx, job, err)
			return err
		}
		return nil
	}
	if err := w.processAll(ctx, job); err != nil {
		w.fail(ctx, job, err)
		return err
	}
	return w.complete(ctx, job)
}

func httpClient() (*http.Client, error) {
	transport := netsafe.Transport()
	if pem := os.Getenv("PTS_CA_PEM"); pem != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(pem)) {
			return nil, errors.New("PTS_CA_PEM is not a valid certificate")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: transport}, nil
}

func (w *worker) fetchJob() (*config, error) {
	request, err := http.NewRequest(http.MethodGet, w.base+"/api/worker/job?id="+url.QueryEscape(w.jobID), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+w.token)
	response, err := w.client.Do(request)
	if err != nil {
		return nil, errors.New("control plane is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("control plane returned status %d", response.StatusCode)
	}
	var job config
	decoder := json.NewDecoder(io.LimitReader(response.Body, 4<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&job); err != nil {
		return nil, errors.New("control plane returned an invalid job")
	}
	return &job, nil
}

func (w *worker) probeAll(ctx context.Context, job *config) error {
	for _, episode := range job.Episodes {
		if err := w.event(ctx, job, "info", fmt.Sprintf("Probing S%02dE%02d", episode.Season, episode.Episode), "probing"); err != nil {
			return err
		}
		input, cleanup, err := w.materialize(ctx, episode)
		if err != nil {
			return w.failWith(ctx, job, fmt.Sprintf("Probe download failed for S%02dE%02d", episode.Season, episode.Episode))
		}
		probe, err := runProbe(ctx, input)
		cleanup()
		if err != nil {
			return w.failWith(ctx, job, fmt.Sprintf("Probe failed for S%02dE%02d", episode.Season, episode.Episode))
		}
		languages := probe.Languages()
		if len(languages) == 0 {
			return w.failWith(ctx, job, fmt.Sprintf("No audio track was detected in S%02dE%02d", episode.Season, episode.Episode))
		}
		bytes, _ := strconv.ParseInt(probe.Format.Size, 10, 64)
		if err := w.postJSON(ctx, "/api/worker/probe", map[string]any{
			"id": job.ID, "generation": job.Generation, "bytes": bytes,
			"season": episode.Season, "episode": episode.Episode, "streams": languages,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (w *worker) processAll(ctx context.Context, job *config) error {
	workdir, err := os.MkdirTemp("", "pts-worker-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workdir)
	for _, episode := range job.Episodes {
		if len(episode.Audio) == 0 {
			return errors.New("job has no selected audio")
		}
		tag := fmt.Sprintf("S%02dE%02d", episode.Season, episode.Episode)
		if err := w.event(ctx, job, "info", "Downloading "+tag, "downloading"); err != nil {
			return err
		}
		input, cleanup, err := w.materialize(ctx, episode)
		if err != nil {
			return fmt.Errorf("download failed for %s", tag)
		}
		output := filepath.Join(workdir, tag+".mp4")
		if err := w.event(ctx, job, "info", "Encoding "+tag, "encoding"); err != nil {
			cleanup()
			return err
		}
		if err := runEncode(ctx, input, output, episode.Audio); err != nil {
			cleanup()
			return fmt.Errorf("encode failed for %s", tag)
		}
		cleanup()
		info, err := os.Stat(output)
		if err != nil || info.Size() <= 0 {
			return fmt.Errorf("encoded file is empty for %s", tag)
		}
		name, err := media.OutputFileName(job.Kind, job.Title, job.Year, episode.Season, episode.Episode)
		if err != nil {
			return err
		}
		if err := w.event(ctx, job, "info", "Uploading "+tag, "uploading"); err != nil {
			return err
		}
		if err := w.upload(ctx, job, name, output); err != nil {
			return fmt.Errorf("upload failed for %s", tag)
		}
		_ = os.Remove(output)
	}
	return nil
}

func (w *worker) materialize(ctx context.Context, episode episode) (string, func(), error) {
	workdir, err := os.MkdirTemp("", "pts-source-*")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { os.RemoveAll(workdir) }
	if err := netsafe.CheckURL(episode.SourceURL); err != nil {
		cleanup()
		return "", func() {}, err
	}
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(episode.SourceName)), ".zip") ||
		isArchiveURL(episode.SourceURL) {
		path, err := extractArchive(ctx, episode.SourceURL, episode.SourceName, workdir)
		if err != nil {
			cleanup()
			return "", func() {}, err
		}
		return path, cleanup, nil
	}
	target := filepath.Join(workdir, "source")
	if err := download(ctx, w.client, episode.SourceURL, target); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return target, cleanup, nil
}

func isArchiveURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && strings.HasSuffix(strings.ToLower(parsed.Path), ".zip")
}

func extractArchive(ctx context.Context, raw, member, workdir string) (string, error) {
	reader, err := ziprange.Open(ctx, netsafeClient(), raw)
	if err != nil {
		return "", err
	}
	entries, err := ziprange.List(ctx, reader)
	if err != nil {
		return "", err
	}
	if member == "" && len(entries) == 1 {
		member = entries[0].Name
	}
	for _, entry := range entries {
		if entry.Name != member {
			continue
		}
		source, err := reader.Open(member)
		if err != nil {
			return "", err
		}
		defer source.Close()
		target := filepath.Join(workdir, "source")
		file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", err
		}
		written, copyErr := io.Copy(file, io.LimitReader(source, 100<<30))
		syncErr := file.Sync()
		closeErr := file.Close()
		if copyErr != nil || syncErr != nil || closeErr != nil || written <= 0 {
			return "", errors.New("archive member could not be extracted")
		}
		return target, nil
	}
	return "", errors.New("archive member was not found")
}

func netsafeClient() *http.Client {
	return &http.Client{Timeout: 0, Transport: netsafe.Transport()}
}

// download performs one attempt. The job-level retry owns the three-attempt
// budget so stage retries cannot multiply it.
func download(ctx context.Context, client *http.Client, raw, target string) error {
	return downloadOnce(ctx, client, raw, target)
}

func downloadOnce(ctx context.Context, client *http.Client, raw, target string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("source is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 || response.ContentLength > maxDownload {
		return fmt.Errorf("source returned status %d", response.StatusCode)
	}
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(file, io.LimitReader(response.Body, maxDownload))
	syncErr := file.Sync()
	closeErr := file.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil || written <= 0 {
		os.Remove(target)
		return errors.New("source download did not complete")
	}
	return nil
}

func runProbe(ctx context.Context, input string) (media.Probe, error) {
	var probe media.Probe
	path, err := exec.LookPath("ffprobe")
	if err != nil {
		return probe, errors.New("ffprobe is not available")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(probeCtx, path, media.ProbeArgs(input)...)
	var stdout bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return probe, errors.New("ffprobe failed")
	}
	if err := json.Unmarshal(stdout.Bytes(), &probe); err != nil {
		return probe, errors.New("ffprobe returned invalid JSON")
	}
	return probe, nil
}

func runEncode(ctx context.Context, input, output string, audio []media.AudioStream) error {
	path, err := exec.LookPath("ffmpeg")
	if err != nil {
		return errors.New("ffmpeg is not available")
	}
	encodeCtx, cancel := context.WithTimeout(ctx, 5*time.Hour)
	defer cancel()
	command := exec.CommandContext(encodeCtx, path, media.EncodeArgs(input, output, audio)...)
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	return command.Run()
}

func (w *worker) upload(ctx context.Context, job *config, name, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return w.uploadOnce(ctx, job, name, path, info.Size())
}

func (w *worker) uploadOnce(ctx context.Context, job *config, name, path string, size int64) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	target := fmt.Sprintf("%s/api/worker/upload?id=%s&generation=%d&name=%s",
		w.base, url.QueryEscape(job.ID), job.Generation, url.QueryEscape(name))
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, target, file)
	if err != nil {
		return err
	}
	request.ContentLength = size
	request.Header.Set("Authorization", "Bearer "+w.token)
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("control plane is unreachable")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("upload returned status %d", response.StatusCode)
	}
	return nil
}

func (w *worker) complete(ctx context.Context, job *config) error {
	return w.postJSON(ctx, "/api/worker/complete", map[string]any{
		"id": job.ID, "generation": job.Generation,
	})
}

func (w *worker) fail(ctx context.Context, job *config, cause error) {
	message := "worker failed"
	if cause != nil {
		message = cause.Error()
	}
	if len(message) > 400 {
		message = message[:400]
	}
	_ = w.postJSON(ctx, "/api/worker/fail", map[string]any{
		"id": job.ID, "generation": job.Generation, "message": message,
	})
}

func (w *worker) failWith(ctx context.Context, job *config, message string) error {
	_ = w.postJSON(ctx, "/api/worker/fail", map[string]any{
		"id": job.ID, "generation": job.Generation, "message": message,
	})
	return errors.New(message)
}

func (w *worker) event(ctx context.Context, job *config, level, message, stage string) error {
	return w.postJSON(ctx, "/api/worker/event", map[string]any{
		"id": job.ID, "generation": job.Generation, "level": level, "message": message, "stage": stage,
	})
}

func (w *worker) postJSON(ctx context.Context, path string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, w.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+w.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("control plane is unreachable")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("control plane returned status %d", response.StatusCode)
	}
	return nil
}

func isHex(value string) bool {
	_, err := strconv.ParseUint(value[:16], 16, 64)
	if err != nil {
		return false
	}
	_, err = strconv.ParseUint(value[16:], 16, 64)
	return err == nil
}
