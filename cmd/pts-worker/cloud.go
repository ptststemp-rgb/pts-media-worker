package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"ptslibrary/internal/netsafe"
	"ptslibrary/internal/s3"
)

func (w *worker) archiveFirst(ctx context.Context, job *config, name string, file *os.File, size int64, checksum string, season, episode int, report func(done, total int64, rate float64)) error {
	input := struct {
		ID         string `json:"id"`
		Generation int64  `json:"generation"`
		Name       string `json:"name"`
		Bytes      int64  `json:"bytes"`
		SHA256     string `json:"sha256"`
	}{job.ID, job.Generation, name, size, checksum}
	payload, err := json.Marshal(input)
	if err != nil {
		return err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, w.base+"/api/worker/cloud", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+w.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("Cloud allocation is unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return nil
	}
	if response.StatusCode != http.StatusOK {
		return errors.New("Cloud allocation could not be verified")
	}
	var plan s3.UploadRequest
	if !decodeClaimResponse(response.Body, 16<<10, &plan) {
		return errors.New("Cloud allocation response is invalid")
	}
	if err := w.uploadArchive(ctx, job, plan, file, size, season, episode, checksum, report); err != nil {
		return err
	}
	return w.confirmArchive(ctx, job, name, size, checksum)
}

func (w *worker) confirmArchive(ctx context.Context, job *config, name string, size int64, checksum string) error {
	input := struct {
		ID         string `json:"id"`
		Generation int64  `json:"generation"`
		Name       string `json:"name"`
		Bytes      int64  `json:"bytes"`
		SHA256     string `json:"sha256"`
		Uploaded   bool   `json:"uploaded"`
	}{job.ID, job.Generation, name, size, checksum, true}
	payload, err := json.Marshal(input)
	if err != nil {
		return err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, w.base+"/api/worker/cloud", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+w.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("Cloud upload outcome is unknown")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return errors.New("Cloud upload could not be verified")
	}
	return nil
}

func (w *worker) uploadArchive(ctx context.Context, job *config, plan s3.UploadRequest, file *os.File, size int64, season, episode int, checksum string, report func(done, total int64, rate float64)) error {
	if netsafe.CheckURL(plan.URL) != nil {
		return errors.New("Cloud upload endpoint is invalid")
	}
	target, err := url.Parse(plan.URL)
	if err != nil || target.RawQuery != "" || target.ForceQuery ||
		!strings.HasPrefix(plan.Headers.Get("Authorization"), "AWS4-HMAC-SHA256 ") ||
		plan.Headers.Get("X-Amz-Content-Sha256") != checksum {
		return errors.New("Cloud upload grant is invalid")
	}
	_ = w.event(ctx, job, "info", "Uploading to Blomp", "uploading_blomp", season, episode)
	err = w.putArchiveOnce(ctx, plan, file, size, report, true)
	if errors.Is(err, errConditionalUnsupported) {
		// Blomp rejects conditional PUT with 501. The key is unique to this
		// job generation and the control plane verifies the object SHA-256,
		// so retry the exact grant without If-None-Match.
		err = w.putArchiveOnce(ctx, plan, file, size, report, false)
	}
	return err
}

var errConditionalUnsupported = errors.New("storage provider does not support conditional writes")

func (w *worker) putArchiveOnce(ctx context.Context, plan s3.UploadRequest, file *os.File, size int64, report func(done, total int64, rate float64), conditional bool) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return errors.New("Cloud upload source could not be rewound")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, plan.URL, newProgressReader(file, size, report))
	if err != nil {
		return errors.New("Cloud upload request is invalid")
	}
	request.ContentLength = size
	request.Header = plan.Headers.Clone()
	request.Header.Del("If-None-Match")
	if conditional {
		request.Header.Set("If-None-Match", "*")
	}
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("Cloud upload outcome is unknown")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode == http.StatusNotImplemented && conditional {
		return errConditionalUnsupported
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusNoContent {
		return errors.New("Cloud upload was not confirmed")
	}
	return nil
}
