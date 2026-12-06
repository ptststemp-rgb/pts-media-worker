// Command pts-worker runs one PTS Library media job inside GitHub Actions.
// It never logs source URLs or credentials.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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
	// Uploaded lists verified outputs carried into this retry generation by
	// the control plane, so this run must not re-download or re-encode them.
	Uploaded []string `json:"uploaded,omitempty"`
}

type episode struct {
	Season        int                        `json:"season"`
	Episode       int                        `json:"episode"`
	Title         string                     `json:"title"`
	SourceURL     string                     `json:"sourceUrl"`
	SourceName    string                     `json:"sourceName"`
	SourceBytes   int64                      `json:"sourceBytes"`
	Audio         []media.AudioStream        `json:"audio"`
	ArchiveMember *ziprange.MemberDescriptor `json:"archiveMember,omitempty"`
}

type worker struct {
	base   string
	token  string
	jobID  string
	client *http.Client
	scoped bool

	progressMu    sync.Mutex
	progressStage string
	progressAt    time.Time
	progressCh    chan progressPacket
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
	attempt := strings.TrimSpace(os.Getenv("PTS_ATTEMPT_ID"))
	base := strings.TrimSuffix(strings.TrimSpace(os.Getenv("PTS_CALLBACK_URL")), "/")
	if len(jobID) != 32 || !isHex(jobID) {
		return errors.New("invalid job identifier")
	}
	if netsafe.CheckURL(base) != nil {
		return errors.New("callback URL must use HTTPS")
	}
	client, err := httpClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Hour+30*time.Minute)
	defer cancel()
	if attempt != "" {
		token, err = claimWorkerGrant(ctx, client, base, jobID, attempt)
		if err != nil {
			return err
		}
	}
	if len(token) < 24 || len(token) > 128 {
		return errors.New("worker token is missing")
	}
	w := &worker{base: base, token: token, jobID: jobID, client: client, scoped: attempt != ""}
	stopProgress := w.startProgress(ctx)
	defer stopProgress()
	job, err := w.fetchJob()
	if err != nil {
		return err
	}
	if job.ID != jobID || job.Generation < 1 {
		return errors.New("job configuration is invalid")
	}
	if attempt != "" {
		go w.maintainGrant(ctx, cancel)
	}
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

func (w *worker) maintainGrant(ctx context.Context, stop context.CancelFunc) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	failed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			heartbeat, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := w.postJSON(heartbeat, "/api/worker/heartbeat", struct{}{})
			cancel()
			if err == nil {
				failed = 0
				continue
			}
			var status callbackStatusError
			failed++
			if (errors.As(err, &status) && (status == http.StatusUnauthorized || status == http.StatusForbidden ||
				status == http.StatusConflict)) || failed >= 3 {
				stop()
				return
			}
		}
	}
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
	transport.ResponseHeaderTimeout = 20 * time.Second
	return &http.Client{Transport: transport, CheckRedirect: safeRedirect}, nil
}

func (w *worker) fetchJob() (*config, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, w.base+"/api/worker/job?id="+url.QueryEscape(w.jobID), nil)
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
		if err := w.event(ctx, job, "info", fmt.Sprintf("Probing S%02dE%02d", episode.Season, episode.Episode), "probing", episode.Season, episode.Episode); err != nil {
			return err
		}
		input, cleanup, err := w.materialize(ctx, episode, nil)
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
	carried := make(map[string]bool, len(job.Uploaded))
	for _, name := range job.Uploaded {
		carried[name] = true
	}
	for _, episode := range job.Episodes {
		if len(episode.Audio) == 0 {
			return errors.New("job has no selected audio")
		}
		tag := fmt.Sprintf("S%02dE%02d", episode.Season, episode.Episode)
		name, err := media.OutputFileName(job.Kind, job.Title, job.Year, episode.Season, episode.Episode)
		if err != nil {
			return err
		}
		if carried[name] {
			if err := w.event(ctx, job, "info", "Reusing verified output "+tag, "uploading", episode.Season, episode.Episode); err != nil {
				return err
			}
			continue
		}
		stage, action := "downloading", "Downloading"
		if archiveEpisode(episode) {
			stage, action = "extracting", "Extracting"
		}
		if err := w.event(ctx, job, "info", action+" "+tag, stage, episode.Season, episode.Episode); err != nil {
			return err
		}
		report := func(done, total int64, rate float64) {
			w.progress(ctx, job, stage, episode.Season, episode.Episode, done, total, rate, "B/s")
		}
		input, cleanup, err := w.materialize(ctx, episode, report)
		if err != nil {
			return fmt.Errorf("download failed for %s", tag)
		}
		output := filepath.Join(workdir, tag+".mp4")
		err = w.encodeEpisode(ctx, job, episode, input, output, tag)
		cleanup()
		if err != nil {
			return err
		}
		if err := w.event(ctx, job, "info", "Uploading "+tag, "uploading", episode.Season, episode.Episode); err != nil {
			return err
		}
		report = func(done, total int64, rate float64) {
			w.progress(ctx, job, "uploading", episode.Season, episode.Episode, done, total, rate, "B/s")
		}
		if err := w.upload(ctx, job, name, output, episode, report); err != nil {
			return fmt.Errorf("upload failed for %s", tag)
		}
		_ = os.Remove(output)
	}
	return nil
}

func archiveEpisode(episode episode) bool {
	if episode.ArchiveMember != nil {
		return true
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(episode.SourceName)), ".zip") ||
		isArchiveURL(episode.SourceURL)
}

func (w *worker) materialize(ctx context.Context, episode episode, report func(done, total int64, rate float64)) (string, func(), error) {
	workdir, err := os.MkdirTemp("", "pts-source-*")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { os.RemoveAll(workdir) }
	if err := netsafe.CheckURL(episode.SourceURL); err != nil {
		cleanup()
		return "", func() {}, err
	}
	target := filepath.Join(workdir, "source")
	if episode.ArchiveMember != nil {
		source, err := ziprange.OpenMember(ctx, w.client, episode.SourceURL, *episode.ArchiveMember)
		if err != nil {
			cleanup()
			return "", func() {}, err
		}
		err = writeSourceProgress(target, source, episode.ArchiveMember.Size, report)
		_ = source.Close()
		if err != nil {
			cleanup()
			return "", func() {}, err
		}
		return target, cleanup, nil
	}
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(episode.SourceName)), ".zip") ||
		isArchiveURL(episode.SourceURL) {
		path, err := extractArchive(ctx, episode.SourceURL, episode.SourceName, workdir, report)
		if err != nil {
			cleanup()
			return "", func() {}, err
		}
		return path, cleanup, nil
	}
	var expected int64
	if len(episode.Audio) > 0 {
		expected = episode.SourceBytes
	}
	if err := downloadOnceProgress(ctx, w.client, episode.SourceURL, target, expected, report); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return target, cleanup, nil
}

func isArchiveURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && strings.HasSuffix(strings.ToLower(parsed.Path), ".zip")
}

func extractArchive(ctx context.Context, raw, member, workdir string, report func(done, total int64, rate float64)) (string, error) {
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
		if err := writeSourceProgress(target, source, entry.Size, report); err != nil {
			return "", errors.New("archive member could not be extracted")
		}
		return target, nil
	}
	return "", errors.New("archive member was not found")
}

func netsafeClient() *http.Client {
	transport := netsafe.Transport()
	transport.ResponseHeaderTimeout = 20 * time.Second
	return &http.Client{Transport: transport, CheckRedirect: safeRedirect}
}

func safeRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 5 || via[0].Header.Get("Authorization") != "" || netsafe.CheckURL(request.URL.String()) != nil {
		return http.ErrUseLastResponse
	}
	request.Header.Del("Referer")
	return nil
}

func downloadOnce(ctx context.Context, client *http.Client, raw, target string, expected int64) error {
	return downloadOnceProgress(ctx, client, raw, target, expected, nil)
}

func downloadOnceProgress(ctx context.Context, client *http.Client, raw, target string, expected int64, report func(done, total int64, rate float64)) error {
	if err := netsafe.CheckURL(raw); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		return errors.New("source is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("source returned status %d", response.StatusCode)
	}
	if encoding := response.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return errors.New("unexpected source content encoding")
	}
	idle := time.AfterFunc(sourceIdleTimeout, cancel)
	defer idle.Stop()
	if expected > 0 && response.ContentLength >= 0 && expected != response.ContentLength {
		return errors.New("source length changed since audio detection")
	}
	if expected <= 0 {
		expected = response.ContentLength
	}
	source := &sourceReader{Reader: response.Body, idle: idle}
	return writeSourceProgress(target, source, expected, report)
}

func (w *worker) upload(ctx context.Context, job *config, name, path string, entry episode, report func(done, total int64, rate float64)) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return w.uploadOnce(ctx, job, name, path, info.Size(), entry, report)
}

func (w *worker) uploadOnce(ctx context.Context, job *config, name, path string, size int64, entry episode, report func(done, total int64, rate float64)) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	digest := sha256.New()
	if n, err := io.Copy(digest, io.LimitReader(file, size+1)); err != nil || n != size {
		return errors.New("could not hash the verified file at its expected length")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return errors.New("could not reopen the verified file for transfer")
	}
	checksum := hex.EncodeToString(digest.Sum(nil))
	if w.scoped {
		blompReport := func(done, total int64, rate float64) {
			w.progress(ctx, job, "uploading_blomp", entry.Season, entry.Episode, done, total, rate, "B/s")
		}
		if err := w.archiveFirst(ctx, job, name, file, size, checksum, entry.Season, entry.Episode, blompReport); err != nil {
			_ = w.event(ctx, job, "warn", "Blomp upload unconfirmed; transferring to VPS", "transferring_vps", entry.Season, entry.Episode)
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return errors.New("could not reopen the file for the VPS transfer")
		}
		_ = w.event(ctx, job, "info", "Transferring to VPS", "transferring_vps", entry.Season, entry.Episode)
		report = func(done, total int64, rate float64) {
			w.progress(ctx, job, "transferring_vps", entry.Season, entry.Episode, done, total, rate, "B/s")
		}
	}
	target := fmt.Sprintf("%s/api/worker/upload?id=%s&generation=%d&name=%s",
		w.base, url.QueryEscape(job.ID), job.Generation, url.QueryEscape(name))
	body := newProgressReader(file, size, report)
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, target, body)
	if err != nil {
		return err
	}
	request.ContentLength = size
	request.Header.Set("Authorization", "Bearer "+w.token)
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("X-PTS-SHA256", checksum)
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

func (w *worker) event(ctx context.Context, job *config, level, message, stage string, position ...int) error {
	payload := map[string]any{
		"id": job.ID, "generation": job.Generation, "level": level, "message": message, "stage": stage,
	}
	if len(position) == 1 {
		return errors.New("a worker event position needs both season and episode")
	}
	if len(position) >= 2 {
		payload["season"] = position[0]
		payload["episode"] = position[1]
	}
	return w.postJSON(ctx, "/api/worker/event", payload)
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
		return callbackStatusError(response.StatusCode)
	}
	return nil
}

type callbackStatusError int

func (e callbackStatusError) Error() string {
	return fmt.Sprintf("control plane returned status %d", e)
}

func isHex(value string) bool {
	_, err := strconv.ParseUint(value[:16], 16, 64)
	if err != nil {
		return false
	}
	_, err = strconv.ParseUint(value[16:], 16, 64)
	return err == nil
}
