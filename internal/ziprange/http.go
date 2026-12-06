package ziprange

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"ptslibrary/internal/netsafe"
)

const (
	requestTimeout  = 20 * time.Second
	metadataTimeout = 45 * time.Second
	maxRequestHops  = 5
)

var errRangeBudget = errors.New("archive range budget exceeded")

type rangeBudget struct {
	mu       sync.Mutex
	bytes    int64
	requests int
}

type rangeBudgetKey struct{}

func (b *rangeBudget) take(bytes int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.requests == 0 || bytes > b.bytes {
		return errRangeBudget
	}
	b.requests--
	b.bytes -= bytes
	return nil
}

// Open proves range support and records a strong identity. A server ignoring
// ranges is rejected before its response body is read. An injected client
// must use a transport that enforces the caller's network policy.
func Open(ctx context.Context, client *http.Client, raw string) (*Reader, error) {
	reader, err := newReader(ctx, client, raw)
	if err != nil {
		return nil, err
	}
	var probe [1]byte
	identity, err := reader.fetch(ctx, 0, probe[:], &rangeBudget{bytes: 2, requests: maxRequestHops})
	if err != nil {
		return nil, err
	}
	reader.identity = identity
	return reader, nil
}

func newReader(ctx context.Context, original *http.Client, raw string) (*Reader, error) {
	if netsafe.CheckURL(raw) != nil {
		return nil, errors.New("source must be a plain HTTPS URL")
	}
	client := http.Client{Transport: netsafe.Transport()}
	if original != nil {
		client = *original
	}
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) >= maxRequestHops || netsafe.CheckURL(request.URL.String()) != nil {
			return errors.New("invalid archive redirect")
		}
		request.Header.Del("Referer")
		if original != nil && original.CheckRedirect != nil {
			if err := original.CheckRedirect(request, via); err != nil {
				return err
			}
		}
		budget, ok := request.Context().Value(rangeBudgetKey{}).(*rangeBudget)
		if !ok {
			return errors.New("archive redirect lost its request budget")
		}
		return budget.take(0)
	}
	return &Reader{
		ctx: ctx, client: &client, raw: raw,
		readBudget: rangeBudget{bytes: 16 << 20, requests: 128},
	}, nil
}

func urlDigest(raw string) string {
	digest := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(digest[:])
}

func (r *Reader) fetch(ctx context.Context, off int64, dst []byte, budget *rangeBudget) (ArchiveIdentity, error) {
	if err := ctx.Err(); err != nil {
		return ArchiveIdentity{}, err
	}
	// Reserve an extra byte so even an overlong, unframed response stays
	// within the budget while we test for EOF.
	if err := budget.take(int64(len(dst)) + 1); err != nil {
		return ArchiveIdentity{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	ctx = context.WithValue(ctx, rangeBudgetKey{}, budget)
	last := off + int64(len(dst)) - 1
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.raw, nil)
	if err != nil {
		return ArchiveIdentity{}, errors.New("invalid archive URL")
	}
	request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", off, last))
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Cache-Control", "no-cache")
	request.Header.Set("User-Agent", "PTSLibrary/1.0")
	if r.identity.ETag != "" {
		request.Header.Set("If-Match", r.identity.ETag)
	}
	response, err := r.client.Do(request)
	if err != nil {
		return ArchiveIdentity{}, requestError(ctx, err, "source is unreachable")
	}
	defer response.Body.Close()
	identity, err := r.validateRange(response, request, off, last)
	if err != nil {
		return ArchiveIdentity{}, err
	}
	if _, err := io.ReadFull(response.Body, dst); err != nil {
		return ArchiveIdentity{}, requestError(ctx, err, "incomplete byte-range response")
	}
	var extra [1]byte
	if _, err := io.ReadFull(response.Body, extra[:]); err != io.EOF {
		if err == nil {
			return ArchiveIdentity{}, errors.New("overlong byte-range response")
		}
		return ArchiveIdentity{}, requestError(ctx, err, "invalid byte-range response")
	}
	return identity, ctx.Err()
}

func requestError(ctx context.Context, err error, message string) error {
	if cause := ctx.Err(); cause != nil {
		return cause
	}
	for _, cause := range []error{context.DeadlineExceeded, context.Canceled, errRangeBudget} {
		if errors.Is(err, cause) {
			return cause
		}
	}
	// A net/http error can contain a signed source or redirect URL.
	return errors.New(message)
}

func (r *Reader) validateRange(response *http.Response, request *http.Request, off, last int64) (ArchiveIdentity, error) {
	if r.Size() != 0 && (response.StatusCode == http.StatusPreconditionFailed ||
		response.StatusCode == http.StatusRequestedRangeNotSatisfiable) {
		return ArchiveIdentity{}, ErrChanged
	}
	if response.StatusCode != http.StatusPartialContent {
		return ArchiveIdentity{}, fmt.Errorf("source did not honour a byte-range request (status %d)", response.StatusCode)
	}
	encoding := response.Header.Values("Content-Encoding")
	ranges := response.Header.Values("Content-Range")
	if len(ranges) != 1 || response.Uncompressed ||
		len(encoding) > 1 || (len(encoding) == 1 && !strings.EqualFold(encoding[0], "identity")) ||
		(response.ContentLength >= 0 && response.ContentLength != last-off+1) {
		return ArchiveIdentity{}, errors.New("invalid byte-range response headers")
	}
	start, end, size, err := parseContentRange(ranges[0])
	if err != nil || start != off || end != last || size == 1 {
		return ArchiveIdentity{}, errors.New("source returned an invalid Content-Range")
	}
	identity, err := r.responseIdentity(response, request, size)
	if r.Size() != 0 && (err != nil || identity != r.identity) {
		return ArchiveIdentity{}, ErrChanged
	}
	return identity, err
}

func (r *Reader) responseIdentity(response *http.Response, request *http.Request, size int64) (ArchiveIdentity, error) {
	tags := response.Header.Values("ETag")
	if len(tags) != 1 || !strongETag(tags[0]) {
		return ArchiveIdentity{}, errors.New("source did not provide a strong ETag")
	}
	lastModified := response.Header.Values("Last-Modified")
	var modified string
	if len(lastModified) > 0 {
		if len(lastModified) != 1 {
			return ArchiveIdentity{}, errors.New("invalid archive Last-Modified header")
		}
		date, err := http.ParseTime(lastModified[0])
		if err != nil {
			return ArchiveIdentity{}, errors.New("invalid archive Last-Modified header")
		}
		modified = date.UTC().Format(http.TimeFormat)
	}
	if response.Request != nil {
		request = response.Request
	}
	target := request.URL.String()
	if netsafe.CheckURL(target) != nil {
		return ArchiveIdentity{}, errors.New("invalid final archive URL")
	}
	return ArchiveIdentity{
		Size: size, ETag: tags[0], LastModified: modified,
		SourceSHA256: urlDigest(r.raw), TargetSHA256: urlDigest(target),
	}, nil
}

func strongETag(tag string) bool {
	if len(tag) < 2 || len(tag) > 512 || tag[0] != '"' || tag[len(tag)-1] != '"' || !utf8.ValidString(tag) {
		return false
	}
	for i := 1; i < len(tag)-1; i++ {
		if tag[i] < '!' || tag[i] == '"' || tag[i] == 0x7f {
			return false
		}
	}
	return true
}

func parseContentRange(value string) (start, end, total int64, err error) {
	unit, rest, ok := strings.Cut(strings.Trim(value, " \t"), " ")
	if !ok || !strings.EqualFold(unit, "bytes") {
		return 0, 0, 0, errors.New("missing byte unit")
	}
	bounds, size, _ := strings.Cut(rest, "/")
	left, right, _ := strings.Cut(bounds, "-")
	first, firstErr := strconv.ParseUint(left, 10, 63)
	last, lastErr := strconv.ParseUint(right, 10, 63)
	length, lengthErr := strconv.ParseUint(size, 10, 63)
	if firstErr != nil || lastErr != nil || lengthErr != nil || first > last || last >= length {
		return 0, 0, 0, errors.New("inconsistent byte range")
	}
	return int64(first), int64(last), int64(length), nil
}
