package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type ArchivePart struct {
	Number int    `xml:"PartNumber"`
	ETag   string `xml:"ETag"`
}

func (c *Client) StartArchive(ctx context.Context, key string) (string, error) {
	headers := make(http.Header)
	headers.Set("Content-Type", "video/mp4")
	query := url.Values{"uploads": {""}}
	response, err := c.archiveControl(ctx, http.MethodPost, key, query, headers, nil)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", objectStatus(response.StatusCode)
	}
	var result struct {
		XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
		UploadID string   `xml:"UploadId"`
	}
	if err := decodeArchiveResponse(response.Body, &result); err != nil || !validArchiveID(result.UploadID) {
		return "", errors.New("storage did not return a valid multipart upload ID")
	}
	return result.UploadID, nil
}

func (c *Client) PutArchivePart(ctx context.Context, key, uploadID string, number int, body io.Reader, size int64, checksum []byte) (ArchivePart, error) {
	if !validArchiveID(uploadID) || number < 1 || number > 10000 || size < 1 || size > SinglePutLimit ||
		len(checksum) != sha256.Size {
		return ArchivePart{}, errors.New("invalid archive part")
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	idle := time.AfterFunc(objectIdle, func() { cancel(errObjectIdle) })
	defer idle.Stop()
	query := url.Values{"uploadId": {uploadID}, "partNumber": {strconv.Itoa(number)}}
	request, err := c.objectRequest(ctx, http.MethodPut, key, query, nil,
		progressReader{io.LimitReader(body, size), idle}, size, hex.EncodeToString(checksum))
	if err != nil {
		return ArchivePart{}, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return ArchivePart{}, objectRequestError(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ArchivePart{}, objectStatus(response.StatusCode)
	}
	etag := response.Header.Get("ETag")
	if etag == "" || len(etag) > 160 || strings.ContainsFunc(etag, unicode.IsControl) {
		return ArchivePart{}, errors.New("storage did not return a valid part ETag")
	}
	return ArchivePart{Number: number, ETag: etag}, nil
}

func (c *Client) FinishArchive(ctx context.Context, key, uploadID string, parts []ArchivePart) error {
	if !validArchiveID(uploadID) || len(parts) == 0 || len(parts) > 10000 {
		return errors.New("invalid archive parts")
	}
	payload, err := xml.Marshal(struct {
		XMLName xml.Name      `xml:"CompleteMultipartUpload"`
		Parts   []ArchivePart `xml:"Part"`
	}{Parts: parts})
	if err != nil {
		return err
	}
	conditional := !c.conditionalUnsupported.Load()
	err = c.finishArchive(ctx, key, uploadID, payload, conditional)
	if err == nil || !errors.Is(err, errConditionalUnsupported) {
		return err
	}
	c.conditionalUnsupported.Store(true)
	_, exists, err := c.HeadObjectSize(ctx, key)
	if err != nil {
		return err
	}
	if exists {
		return ErrObjectExists
	}
	return c.finishArchive(ctx, key, uploadID, payload, false)
}

func (c *Client) finishArchive(ctx context.Context, key, uploadID string, payload []byte, conditional bool) error {
	headers := make(http.Header)
	headers.Set("Content-Type", "application/xml")
	if conditional {
		headers.Set("If-None-Match", "*")
	}
	response, err := c.archiveControl(ctx, http.MethodPost, key, url.Values{"uploadId": {uploadID}}, headers, payload)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusPreconditionFailed {
		return ErrObjectExists
	}
	if response.StatusCode == http.StatusNotImplemented && conditional {
		var detail struct {
			XMLName xml.Name `xml:"Error"`
			Code    string   `xml:"Code"`
		}
		raw, readErr := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		if readErr == nil && xml.Unmarshal(raw, &detail) == nil && detail.Code == "NotImplemented" {
			return errConditionalUnsupported
		}
		return objectStatus(response.StatusCode)
	}
	if response.StatusCode != http.StatusOK {
		return objectStatus(response.StatusCode)
	}
	// CompleteMultipartUpload may return an Error XML body with HTTP 200.
	var result struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
	}
	return decodeArchiveResponse(response.Body, &result)
}

// AbortArchive affects only an identified incomplete multipart upload. It
// cannot delete a committed object at the same key.
func (c *Client) AbortArchive(ctx context.Context, key, uploadID string) error {
	if !validArchiveID(uploadID) {
		return errors.New("invalid archive upload ID")
	}
	response, err := c.archiveControl(ctx, http.MethodDelete, key, url.Values{"uploadId": {uploadID}}, nil, nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent ||
		(response.StatusCode == http.StatusNotFound && s3ErrorCode(response.Body) == "NoSuchUpload") {
		return nil
	}
	return objectStatus(response.StatusCode)
}

func (c *Client) archiveControl(ctx context.Context, method, key string, query url.Values, headers http.Header, body []byte) (*http.Response, error) {
	payloadHash := sha256.Sum256(body)
	var reader io.Reader
	if len(body) != 0 {
		reader = bytes.NewReader(body)
	}
	req, err := c.objectRequest(ctx, method, key, query, headers, reader, int64(len(body)), hex.EncodeToString(payloadHash[:]))
	if err != nil {
		return nil, err
	}
	response, err := c.http.Do(req)
	if err != nil {
		return nil, objectRequestError(ctx, err)
	}
	return response, nil
}

func decodeArchiveResponse(body io.Reader, result any) error {
	payload, err := io.ReadAll(io.LimitReader(body, maxResponse+1))
	if err != nil || len(payload) > maxResponse || xml.Unmarshal(payload, result) != nil {
		return errors.New("invalid multipart upload response")
	}
	return nil
}

func validArchiveID(uploadID string) bool {
	return uploadID != "" && len(uploadID) <= 8192 && !strings.ContainsFunc(uploadID, unicode.IsControl)
}
