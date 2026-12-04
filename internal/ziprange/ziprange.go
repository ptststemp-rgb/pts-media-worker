// Package ziprange reads a remote ZIP archive without downloading it. Every
// read is an HTTP byte-range request, and the archive is parsed with
// archive/zip over an io.ReaderAt.
package ziprange

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"ptslibrary/internal/netsafe"
)

const (
	blockSize    = 64 << 10
	maxBlocks    = 32
	maxReadAt    = 4 << 20
	maxEntries   = 20000
	maxUnpacked  = 20 << 30
	maxRatio     = 200
	maxPathBytes = 512
)

// Reader is a bounded, validating io.ReaderAt over an HTTPS range endpoint.
type Reader struct {
	client *http.Client
	url    string
	size   int64
	etag   string
	mod    string

	mu     sync.Mutex
	blocks map[int64][]byte
}

// Open proves range support and records the archive identity. A server that
// does not answer with 206 and a matching Content-Range is rejected before any
// archive bytes are read.
func Open(ctx context.Context, client *http.Client, raw string) (*Reader, error) {
	if err := netsafe.CheckURL(raw); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second, Transport: netsafe.Transport()}
	}
	reader := &Reader{client: client, url: raw, blocks: map[int64][]byte{}}
	response, err := reader.request(ctx, 0, 0)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("source did not honour a byte-range request (status %d)", response.StatusCode)
	}
	start, end, total, err := parseContentRange(response.Header.Get("Content-Range"))
	if err != nil || start != 0 || end != 0 || total <= 0 {
		return nil, errors.New("source returned an invalid Content-Range")
	}
	if response.Header.Get("Content-Encoding") != "" && !strings.EqualFold(response.Header.Get("Content-Encoding"), "identity") {
		return nil, errors.New("source applied content encoding to a range response")
	}
	reader.size = total
	reader.etag = response.Header.Get("ETag")
	reader.mod = response.Header.Get("Last-Modified")
	return reader, nil
}

// Size is the archive length in bytes.
func (r *Reader) Size() int64 { return r.size }

// URL is the validated source URL, useful for diagnostics without credentials.
func (r *Reader) URL() string {
	parsed, err := url.Parse(r.url)
	if err != nil {
		return ""
	}
	parsed.RawQuery = ""
	parsed.User = nil
	return parsed.String()
}

func (r *Reader) request(ctx context.Context, start, end int64) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "PTSLibrary/1.0")
	return r.client.Do(request)
}

func parseContentRange(value string) (start, end, total int64, err error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(value), "bytes ")
	if !ok {
		return 0, 0, 0, errors.New("missing byte unit")
	}
	rangePart, totalPart, ok := strings.Cut(rest, "/")
	if !ok {
		return 0, 0, 0, errors.New("missing total")
	}
	left, right, ok := strings.Cut(rangePart, "-")
	if !ok {
		return 0, 0, 0, errors.New("missing range separator")
	}
	if start, err = strconv.ParseInt(left, 10, 64); err != nil {
		return 0, 0, 0, err
	}
	if end, err = strconv.ParseInt(right, 10, 64); err != nil {
		return 0, 0, 0, err
	}
	if totalPart == "*" {
		return 0, 0, 0, errors.New("unknown archive size")
	}
	if total, err = strconv.ParseInt(totalPart, 10, 64); err != nil {
		return 0, 0, 0, err
	}
	if start < 0 || end < start || total <= end {
		return 0, 0, 0, errors.New("inconsistent byte range")
	}
	return start, end, total, nil
}

func (r *Reader) fetch(ctx context.Context, block int64) ([]byte, error) {
	if cached, ok := r.blocks[block]; ok {
		return cached, nil
	}
	start := block * blockSize
	end := start + blockSize - 1
	if end >= r.size {
		end = r.size - 1
	}
	response, err := r.request(ctx, start, end)
	if err != nil {
		return nil, errors.New("source is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("source stopped honouring byte ranges (status %d)", response.StatusCode)
	}
	if response.Header.Get("Content-Encoding") != "" && !strings.EqualFold(response.Header.Get("Content-Encoding"), "identity") {
		return nil, errors.New("source applied content encoding")
	}
	gotStart, gotEnd, total, err := parseContentRange(response.Header.Get("Content-Range"))
	if err != nil || gotStart != start || gotEnd != end || total != r.size {
		return nil, errors.New("source returned a mismatched byte range")
	}
	if r.etag != "" && response.Header.Get("ETag") != r.etag {
		return nil, errors.New("source archive changed during the read")
	}
	if r.mod != "" && response.Header.Get("Last-Modified") != r.mod {
		return nil, errors.New("source archive changed during the read")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, blockSize))
	if err != nil || int64(len(body)) != end-start+1 {
		return nil, errors.New("short byte-range response")
	}
	if len(r.blocks) >= maxBlocks {
		for key := range r.blocks {
			delete(r.blocks, key)
			break
		}
	}
	r.blocks[block] = body
	return body, nil
}

// ReadAt implements io.ReaderAt with a bounded request size and cache.
func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || int64(len(p)) > maxReadAt || off > r.size {
		return 0, errors.New("invalid read range")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off+int64(len(p)) > r.size {
		limit := r.size - off
		n, err := r.readFull(p[:limit], off)
		if err != nil {
			return n, err
		}
		return n, io.EOF
	}
	return r.readFull(p, off)
}

func (r *Reader) readFull(p []byte, off int64) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	read := 0
	for read < len(p) {
		position := off + int64(read)
		block := position / blockSize
		blockStart := block * blockSize
		data, err := r.fetch(context.Background(), block)
		if err != nil {
			return read, err
		}
		copied := copy(p[read:], data[position-blockStart:])
		if copied == 0 {
			return read, io.ErrUnexpectedEOF
		}
		read += copied
	}
	return read, nil
}

// Entry is one safe archive member.
type Entry struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	Compressed int64  `json:"compressed"`
	Method     uint16 `json:"-"`
}

// List parses the central directory and rejects unsafe or hostile archives.
func List(ctx context.Context, reader *Reader) ([]Entry, error) {
	archive, err := zip.NewReader(reader, reader.size)
	if err != nil {
		return nil, fmt.Errorf("invalid ZIP archive: %w", err)
	}
	if len(archive.File) == 0 || len(archive.File) > maxEntries {
		return nil, errors.New("archive has an unsupported entry count")
	}
	seen := make(map[string]bool, len(archive.File))
	var entries []Entry
	var total uint64
	for _, file := range archive.File {
		if err := safeName(file.Name); err != nil {
			return nil, err
		}
		folded := strings.ToLower(file.Name)
		if seen[folded] {
			return nil, errors.New("archive contains duplicate names")
		}
		seen[folded] = true
		if file.Flags&0x1 != 0 {
			return nil, errors.New("encrypted archives are not supported")
		}
		if file.Method != zip.Store && file.Method != zip.Deflate {
			return nil, errors.New("archive uses an unsupported compression method")
		}
		if file.UncompressedSize64 > maxUnpacked || file.CompressedSize64 > maxUnpacked {
			return nil, errors.New("archive member exceeds the size limit")
		}
		if file.CompressedSize64 > 0 && file.UncompressedSize64/file.CompressedSize64 > maxRatio &&
			file.UncompressedSize64 > 8<<20 {
			return nil, errors.New("archive member has a suspicious compression ratio")
		}
		total += file.UncompressedSize64
		if total > maxUnpacked {
			return nil, errors.New("archive expands beyond the size limit")
		}
		entries = append(entries, Entry{
			Name: file.Name, Size: int64(file.UncompressedSize64),
			Compressed: int64(file.CompressedSize64), Method: file.Method,
		})
		if len(entries) >= maxEntries {
			break
		}
	}
	return entries, nil
}

// Open returns a checksum-verifying reader for one listed member.
func (r *Reader) Open(name string) (io.ReadCloser, error) {
	archive, err := zip.NewReader(r, r.size)
	if err != nil {
		return nil, err
	}
	for _, file := range archive.File {
		if file.Name == name {
			if file.Flags&0x1 != 0 {
				return nil, errors.New("encrypted archives are not supported")
			}
			return file.Open()
		}
	}
	return nil, errors.New("archive member not found")
}

func safeName(name string) error {
	if name == "" || len(name) > maxPathBytes || strings.ContainsAny(name, "\x00\\") {
		return errors.New("archive contains an unsafe path")
	}
	if strings.HasPrefix(name, "/") || strings.Contains(name, "../") || name == ".." {
		return errors.New("archive contains a path traversal")
	}
	if len(name) >= 2 && name[1] == ':' {
		return errors.New("archive contains an absolute volume path")
	}
	return nil
}
