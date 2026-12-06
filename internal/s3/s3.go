// Package s3 implements path-style, HTTPS SigV4 requests for storage checks,
// inventory and archival transfers.
package s3

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxResponse = 2 << 20

type Config struct {
	Endpoint  string
	Region    string
	Bucket    string
	AccessKey string
	SecretKey string
}

type Client struct {
	cfg      Config
	http     *http.Client
	now      func() time.Time
	endpoint *url.URL
}

func New(cfg Config, client *http.Client) (*Client, error) {
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("S3 endpoint must be a plain HTTPS URL")
	}
	if cfg.Region == "" || cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("S3 configuration is incomplete")
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	scoped := *client
	scoped.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	scoped.Jar = nil
	return &Client{cfg: cfg, http: &scoped, now: time.Now, endpoint: endpoint}, nil
}

// Object is one listed key.
type Object struct {
	Key  string
	Size int64
}

type ListResult struct {
	Objects   []Object
	Truncated bool
	Next      string
}

// List returns one page of objects. A page is capped by the caller.
func (c *Client) List(ctx context.Context, prefix, token string, maxKeys int) (ListResult, error) {
	if maxKeys < 1 || maxKeys > 1000 {
		return ListResult{}, errors.New("invalid page size")
	}
	query := url.Values{
		"list-type":     {"2"},
		"max-keys":      {strconv.Itoa(maxKeys)},
		"encoding-type": {"url"},
	}
	if prefix != "" {
		query.Set("prefix", prefix)
	}
	if token != "" {
		query.Set("continuation-token", token)
	}
	body, err := c.do(ctx, http.MethodGet, query, nil)
	if err != nil {
		return ListResult{}, err
	}
	var parsed struct {
		XMLName  xml.Name `xml:"ListBucketResult"`
		Contents []struct {
			Key  string `xml:"Key"`
			Size *int64 `xml:"Size"`
		} `xml:"Contents"`
		IsTruncated           *bool  `xml:"IsTruncated"`
		NextContinuationToken string `xml:"NextContinuationToken"`
	}
	if err := xml.Unmarshal(body, &parsed); err != nil || parsed.IsTruncated == nil || len(parsed.Contents) > maxKeys {
		return ListResult{}, errors.New("invalid listing response")
	}
	result := ListResult{Truncated: *parsed.IsTruncated, Next: parsed.NextContinuationToken}
	if result.Truncated != (result.Next != "") || len(result.Next) > 8192 {
		return ListResult{}, errors.New("invalid listing continuation")
	}
	for _, item := range parsed.Contents {
		key, err := url.PathUnescape(item.Key)
		if err != nil || key == "" || len(key) > 1024 {
			return ListResult{}, errors.New("invalid object key encoding")
		}
		if item.Size == nil || *item.Size < 0 {
			return ListResult{}, errors.New("invalid object size")
		}
		result.Objects = append(result.Objects, Object{Key: key, Size: *item.Size})
	}
	return result, nil
}

// Head verifies that the bucket is reachable and readable.
func (c *Client) Head(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodHead, url.Values{}, nil)
	return err
}

// PutObject uploads one object with an unsigned payload over TLS. The caller
// supplies the exact length so a short read cannot silently truncate.
func (c *Client) PutObject(ctx context.Context, key string, body io.Reader, size int64, contentType string) error {
	if size <= 0 || size > 5<<30 || key == "" || strings.HasPrefix(key, "/") || strings.Contains(key, "..") {
		return errors.New("invalid object upload")
	}
	target := *c.endpoint
	target.Path = strings.TrimSuffix(c.endpoint.Path, "/") + "/" + c.cfg.Bucket + "/" + key
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, target.String(), io.LimitReader(body, size))
	if err != nil {
		return err
	}
	request.ContentLength = size
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	stamp := c.now().UTC()
	amzDate := stamp.Format("20060102T150405Z")
	date := stamp.Format("20060102")
	request.Header.Set("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
	request.Header.Set("x-amz-date", amzDate)
	request.Header.Set("Host", target.Host)

	canonicalHeaders := "host:" + target.Host + "\n" +
		"x-amz-content-sha256:UNSIGNED-PAYLOAD\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		http.MethodPut, target.EscapedPath(), "", canonicalHeaders, signedHeaders, "UNSIGNED-PAYLOAD",
	}, "\n")
	scope := date + "/" + c.cfg.Region + "/s3/aws4_request"
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	signature := hex.EncodeToString(hmacSHA256(c.signingKey(date), []byte(stringToSign)))
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.cfg.AccessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)

	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("storage endpoint unreachable: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		switch response.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return errors.New("storage credentials were rejected")
		case http.StatusTooManyRequests:
			return errors.New("storage endpoint is rate limiting")
		}
		return fmt.Errorf("storage endpoint returned status %d", response.StatusCode)
	}
	return nil
}

func (c *Client) do(ctx context.Context, method string, query url.Values, body []byte) ([]byte, error) {
	target := *c.endpoint
	target.Path = strings.TrimSuffix(c.endpoint.Path, "/") + "/" + c.cfg.Bucket
	target.RawQuery = canonicalQuery(query)
	payloadHash := sha256.Sum256(body)
	request, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	stamp := c.now().UTC()
	amzDate := stamp.Format("20060102T150405Z")
	date := stamp.Format("20060102")
	request.Header.Set("x-amz-content-sha256", hex.EncodeToString(payloadHash[:]))
	request.Header.Set("x-amz-date", amzDate)
	request.Header.Set("Host", target.Host)

	canonicalHeaders := "host:" + target.Host + "\n" +
		"x-amz-content-sha256:" + hex.EncodeToString(payloadHash[:]) + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		method,
		target.EscapedPath(),
		canonicalQuery(query),
		canonicalHeaders,
		signedHeaders,
		hex.EncodeToString(payloadHash[:]),
	}, "\n")
	scope := date + "/" + c.cfg.Region + "/s3/aws4_request"
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	signature := hex.EncodeToString(hmacSHA256(c.signingKey(date), []byte(stringToSign)))
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.cfg.AccessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)

	response, err := c.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("storage endpoint unreachable: %w", err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil {
		return nil, errors.New("could not read storage response")
	}
	if len(payload) > maxResponse {
		return nil, errors.New("storage response exceeded the limit")
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		switch response.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, errors.New("storage credentials were rejected")
		case http.StatusNotFound:
			return nil, errors.New("storage bucket was not found")
		case http.StatusTooManyRequests:
			return nil, errors.New("storage endpoint is rate limiting")
		}
		return nil, fmt.Errorf("storage endpoint returned status %d", response.StatusCode)
	}
	return payload, nil
}

func (c *Client) signingKey(date string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+c.cfg.SecretKey), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(c.cfg.Region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// canonicalQuery sorts and RFC 3986-encodes parameters. url.Values.Encode
// encodes spaces as '+', which SigV4 does not accept.
func canonicalQuery(values url.Values) string {
	pairs := make([]string, 0, len(values))
	for key, list := range values {
		for _, value := range list {
			pairs = append(pairs, encode(key)+"="+encode(value))
		}
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "&")
}

func encode(value string) string {
	escaped := url.QueryEscape(value)
	escaped = strings.ReplaceAll(escaped, "+", "%20")
	escaped = strings.ReplaceAll(escaped, "%7E", "~")
	return escaped
}

// ListBuckets returns the bucket names visible to the credential. Blomp
// exposes buckets through the S3 root listing.
func (c *Client) ListBuckets(ctx context.Context) ([]string, error) {
	target := *c.endpoint
	target.Path = strings.TrimSuffix(c.endpoint.Path, "/") + "/"
	target.RawQuery = ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	stamp := c.now().UTC()
	amzDate := stamp.Format("20060102T150405Z")
	date := stamp.Format("20060102")
	request.Header.Set("x-amz-content-sha256", emptySHA256)
	request.Header.Set("x-amz-date", amzDate)
	request.Header.Set("Host", target.Host)
	canonicalHeaders := "host:" + target.Host + "\n" +
		"x-amz-content-sha256:" + emptySHA256 + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{http.MethodGet, target.EscapedPath(), "", canonicalHeaders, signedHeaders, emptySHA256}, "\n")
	scope := date + "/" + c.cfg.Region + "/s3/aws4_request"
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	signature := hex.EncodeToString(hmacSHA256(c.signingKey(date), []byte(stringToSign)))
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.cfg.AccessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
	response, err := c.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("storage endpoint unreachable: %w", err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(payload) > maxResponse {
		return nil, errors.New("could not read bucket listing")
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, fmt.Errorf("storage endpoint returned status %d", response.StatusCode)
	}
	var parsed struct {
		Buckets []struct {
			Name string `xml:"Name"`
		} `xml:"Buckets>Bucket"`
	}
	if err := xml.Unmarshal(payload, &parsed); err != nil {
		return nil, errors.New("invalid bucket listing response")
	}
	names := make([]string, 0, len(parsed.Buckets))
	for _, bucket := range parsed.Buckets {
		names = append(names, bucket.Name)
	}
	return names, nil
}

// HeadObject verifies one object exists and returns its recorded length. It is
// used by Settings to prove that a write can be read back immediately.
func (c *Client) HeadObject(ctx context.Context, key string, want int64) error {
	if key == "" || strings.HasPrefix(key, "/") || strings.Contains(key, "..") {
		return errors.New("invalid object key")
	}
	target := *c.endpoint
	target.Path = strings.TrimSuffix(c.endpoint.Path, "/") + "/" + c.cfg.Bucket + "/" + key
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, target.String(), nil)
	if err != nil {
		return err
	}
	stamp := c.now().UTC()
	amzDate := stamp.Format("20060102T150405Z")
	date := stamp.Format("20060102")
	request.Header.Set("x-amz-content-sha256", emptySHA256)
	request.Header.Set("x-amz-date", amzDate)
	request.Header.Set("Host", target.Host)
	canonicalHeaders := "host:" + target.Host + "\n" +
		"x-amz-content-sha256:" + emptySHA256 + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{http.MethodHead, target.EscapedPath(), "", canonicalHeaders, signedHeaders, emptySHA256}, "\n")
	scope := date + "/" + c.cfg.Region + "/s3/aws4_request"
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	signature := hex.EncodeToString(hmacSHA256(c.signingKey(date), []byte(stringToSign)))
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.cfg.AccessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("storage endpoint unreachable: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("storage endpoint returned status %d", response.StatusCode)
	}
	if response.ContentLength != want {
		return fmt.Errorf("storage object length %d does not match %d", response.ContentLength, want)
	}
	return nil
}

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// DeleteObject removes one disposable object.
func (c *Client) DeleteObject(ctx context.Context, key string) error {
	if key == "" || strings.HasPrefix(key, "/") || strings.Contains(key, "..") {
		return errors.New("invalid object key")
	}
	target := *c.endpoint
	target.Path = strings.TrimSuffix(c.endpoint.Path, "/") + "/" + c.cfg.Bucket + "/" + key
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, target.String(), nil)
	if err != nil {
		return err
	}
	stamp := c.now().UTC()
	amzDate := stamp.Format("20060102T150405Z")
	date := stamp.Format("20060102")
	request.Header.Set("x-amz-content-sha256", emptySHA256)
	request.Header.Set("x-amz-date", amzDate)
	request.Header.Set("Host", target.Host)
	canonicalHeaders := "host:" + target.Host + "\n" +
		"x-amz-content-sha256:" + emptySHA256 + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{http.MethodDelete, target.EscapedPath(), "", canonicalHeaders, signedHeaders, emptySHA256}, "\n")
	scope := date + "/" + c.cfg.Region + "/s3/aws4_request"
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	signature := hex.EncodeToString(hmacSHA256(c.signingKey(date), []byte(stringToSign)))
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.cfg.AccessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("storage endpoint unreachable: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("storage endpoint returned status %d", response.StatusCode)
	}
	return nil
}
