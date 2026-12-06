package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	SinglePutLimit = 5 << 30
	objectIdle     = 45 * time.Second
)

var (
	ErrObjectMissing  = errors.New("storage object is missing")
	ErrObjectMismatch = errors.New("storage object did not match the verified length or SHA-256")
	ErrObjectExists   = errors.New("storage object already exists")
	ErrObjectRejected = errors.New("storage rejected the object before writing it")
	errObjectIdle     = errors.New("storage object transfer stalled")
	// Blomp returns 501 NotImplemented for conditional object PUTs. The
	// fallback checks existence first, writes unconditionally, and callers
	// still verify the exact SHA-256 after the write.
	errConditionalUnsupported = errors.New("storage does not support conditional object writes")
)

// PutArchive signs an exact payload and normally asks the service to reject
// overwriting an existing key. Providers without conditional PUT support get
// a HEAD existence check followed by an unconditional PUT; the caller must
// verify the object afterwards. The reader must be seekable for that fallback.
func (c *Client) PutArchive(ctx context.Context, key string, body io.Reader, size int64, checksum []byte) error {
	if size <= 0 || size > SinglePutLimit || len(checksum) != sha256.Size {
		return errors.New("invalid archive length or SHA-256")
	}
	if c.conditionalUnsupported.Load() {
		return c.putArchiveUnconditional(ctx, key, body, size, checksum)
	}
	err := c.putArchive(ctx, key, body, size, checksum, true)
	if err == nil || !errors.Is(err, errConditionalUnsupported) {
		return err
	}
	seeker, ok := body.(io.Seeker)
	if !ok {
		return err
	}
	if _, err := seeker.Seek(0, io.SeekStart); err != nil {
		return errors.New("archive payload could not be rewound for the storage fallback")
	}
	c.conditionalUnsupported.Store(true)
	return c.putArchiveUnconditional(ctx, key, body, size, checksum)
}

func (c *Client) putArchiveUnconditional(ctx context.Context, key string, body io.Reader, size int64, checksum []byte) error {
	_, exists, err := c.HeadObjectSize(ctx, key)
	if err != nil {
		return err
	}
	if exists {
		// The key is scoped to one job generation. An existing object is
		// either a completed earlier write or a conflicting archive; never
		// overwrite it implicitly.
		return ErrObjectExists
	}
	return c.putArchive(ctx, key, body, size, checksum, false)
}

func (c *Client) putArchive(ctx context.Context, key string, body io.Reader, size int64, checksum []byte, conditional bool) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	idle := time.AfterFunc(objectIdle, func() { cancel(errObjectIdle) })
	defer idle.Stop()
	headers := make(http.Header)
	headers.Set("Content-Type", "video/mp4")
	if conditional {
		headers.Set("If-None-Match", "*")
	}
	request, err := c.objectRequest(ctx, http.MethodPut, key, nil, headers,
		progressReader{io.LimitReader(body, size), idle}, size, hex.EncodeToString(checksum))
	if err != nil {
		return err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return objectRequestError(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusPreconditionFailed {
		return ErrObjectExists
	}
	if response.StatusCode == http.StatusNotImplemented {
		var detail struct {
			XMLName xml.Name `xml:"Error"`
			Code    string   `xml:"Code"`
		}
		raw, readErr := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		if readErr == nil && xml.Unmarshal(raw, &detail) == nil && detail.Code == "NotImplemented" && conditional {
			return errConditionalUnsupported
		}
		return objectStatus(response.StatusCode)
	}
	switch response.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestEntityTooLarge:
		return fmt.Errorf("%w (HTTP %d)", ErrObjectRejected, response.StatusCode)
	default:
		return objectStatus(response.StatusCode)
	}
}

// VerifyObject checks the actual bytes from the provider. ETags and
// user-supplied metadata are not integrity evidence.
func (c *Client) VerifyObject(ctx context.Context, key string, size int64, checksum []byte) error {
	if size <= 0 || size == math.MaxInt64 || len(checksum) != sha256.Size {
		return errors.New("invalid archive length or SHA-256")
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	idle := time.AfterFunc(objectIdle, func() { cancel(errObjectIdle) })
	defer idle.Stop()
	headers := make(http.Header)
	headers.Set("Accept-Encoding", "identity")
	request, err := c.objectRequest(ctx, http.MethodGet, key, nil, headers, nil, 0, emptySHA256)
	if err != nil {
		return err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return objectRequestError(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound && isMissingKey(response.Body) {
		return ErrObjectMissing
	}
	if response.StatusCode != http.StatusOK {
		return objectStatus(response.StatusCode)
	}
	if (response.ContentLength >= 0 && response.ContentLength != size) || response.Header.Get("Content-Range") != "" ||
		(response.Header.Get("Content-Encoding") != "" && response.Header.Get("Content-Encoding") != "identity") {
		return ErrObjectMismatch
	}
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(progressReader{response.Body, idle}, size+1))
	if err != nil {
		return objectRequestError(ctx, err)
	}
	if n != size || !bytes.Equal(sum.Sum(nil), checksum) {
		return ErrObjectMismatch
	}
	return nil
}

type progressReader struct {
	reader io.Reader
	idle   *time.Timer
}

func (p progressReader) Read(buffer []byte) (int, error) {
	n, err := p.reader.Read(buffer)
	if n > 0 {
		p.idle.Reset(objectIdle)
	}
	return n, err
}

func objectRequestError(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	// net/http errors can contain private object keys or a continuation token.
	return fmt.Errorf("storage object request failed (%T)", err)
}

func isMissingKey(body io.Reader) bool {
	return s3ErrorCode(body) == "NoSuchKey"
}

func s3ErrorCode(body io.Reader) string {
	var detail struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
	}
	raw, err := io.ReadAll(io.LimitReader(body, 16<<10))
	if err != nil || xml.Unmarshal(raw, &detail) != nil {
		return ""
	}
	return detail.Code
}

func objectStatus(code int) error {
	return fmt.Errorf("storage endpoint returned status %d", code)
}

func (c *Client) objectRequest(ctx context.Context, method, key string, query url.Values, headers http.Header,
	body io.Reader, size int64, payloadHash string) (*http.Request, error) {
	if key == "" || len(key) > 1024 || strings.ContainsFunc(key, unicode.IsControl) {
		return nil, errors.New("invalid object key")
	}
	for _, part := range strings.Split(key, "/") {
		if part == "" || part == "." || part == ".." {
			return nil, errors.New("invalid object key")
		}
	}
	target := *c.endpoint
	target.Path = strings.TrimSuffix(target.Path, "/") + "/" + c.cfg.Bucket + "/" + key
	path := strings.Split(target.Path, "/")
	for i := range path {
		path[i] = encode(path[i])
	}
	target.RawPath = strings.Join(path, "/")
	target.RawQuery = canonicalQuery(query)
	req, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = size
	c.signObjectRequest(req, headers, payloadHash)
	return req, nil
}

func (c *Client) signObjectRequest(req *http.Request, headers http.Header, payloadHash string) {
	stamp := c.now().UTC()
	amzDate := stamp.Format("20060102T150405Z")
	date := stamp.Format("20060102")
	if headers != nil {
		req.Header = headers
	}
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("X-Amz-Date", amzDate)
	canonical := map[string]string{"host": req.URL.Host}
	for key, values := range req.Header {
		canonical[strings.ToLower(key)] = strings.Join(values, ",")
	}
	keys := make([]string, 0, len(canonical))
	for key := range canonical {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var canonicalHeaders strings.Builder
	for _, key := range keys {
		canonicalHeaders.WriteString(key + ":" + canonical[key] + "\n")
	}
	signed := strings.Join(keys, ";")
	request := strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery,
		canonicalHeaders.String(), signed, payloadHash}, "\n")
	scope := date + "/" + c.cfg.Region + "/s3/aws4_request"
	digest := sha256.Sum256([]byte(request))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(digest[:])
	signature := hex.EncodeToString(hmacSHA256(c.signingKey(date), []byte(toSign)))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.cfg.AccessKey+"/"+scope+
		", SignedHeaders="+signed+", Signature="+signature)
}
