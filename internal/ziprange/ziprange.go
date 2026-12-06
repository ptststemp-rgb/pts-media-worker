// Package ziprange inspects remote ZIP metadata and streams selected members
// over validated HTTPS byte ranges.
package ziprange

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	maxReadAt    = 4 << 20
	maxEntries   = 20000
	maxUnpacked  = 20 << 30
	maxRatio     = 200
	maxPathBytes = 512
)

// ErrChanged indicates that the source no longer matches an inspected archive
// or member. Inspect the source again before accepting a new descriptor.
var ErrChanged = errors.New("source archive changed")

// ArchiveIdentity pins a representation to a strong ETag, a length, and the
// original and final request URLs. URL digests avoid copying signed URLs into
// metadata; keep the original URL separately for reopening a member.
type ArchiveIdentity struct {
	Size         int64  `json:"size"`
	ETag         string `json:"etag"`
	LastModified string `json:"lastModified,omitempty"`
	SourceSHA256 string `json:"sourceSha256"`
	TargetSHA256 string `json:"targetSha256"`
}

// MemberDescriptor is a durable value identifying a member of one archive
// version. Offset is the absolute offset of its local ZIP header. OpenMember
// compares the entire descriptor with current metadata before reading data.
type MemberDescriptor struct {
	Archive    ArchiveIdentity `json:"archive"`
	Name       string          `json:"name"`
	Offset     int64           `json:"offset"`
	Size       int64           `json:"size"`
	Compressed int64           `json:"compressed"`
	Method     uint16          `json:"method"`
	CRC32      uint32          `json:"crc32"`
}

// ArchiveDescriptor is an immutable catalog of validated central metadata.
type ArchiveDescriptor struct {
	identity ArchiveIdentity
	members  []memberRecord
	index    map[string]int
}

func (a ArchiveDescriptor) Identity() ArchiveIdentity { return a.identity }

// Members returns detached descriptors in central directory order.
func (a ArchiveDescriptor) Members() []MemberDescriptor {
	members := make([]MemberDescriptor, len(a.members))
	for i, member := range a.members {
		members[i] = member.descriptor
	}
	return members
}

// Member looks up the exact archive path.
func (a ArchiveDescriptor) Member(name string) (MemberDescriptor, bool) {
	record, ok := a.member(name)
	return record.descriptor, ok
}

func (a ArchiveDescriptor) member(name string) (memberRecord, bool) {
	if i, ok := a.index[nameKey(name)]; ok && a.members[i].descriptor.Name == name {
		return a.members[i], true
	}
	return memberRecord{}, false
}

// Inspect reads the end records and central directory without opening any
// member. URL extensions are irrelevant.
func Inspect(ctx context.Context, client *http.Client, raw string) (ArchiveDescriptor, error) {
	reader, err := Open(ctx, client, raw)
	if err != nil {
		return ArchiveDescriptor{}, err
	}
	return reader.describe(ctx)
}

// Reader is a bounded, validating io.ReaderAt over an HTTPS range endpoint.
// The context supplied to Open applies for the life of the reader.
type Reader struct {
	ctx        context.Context
	client     *http.Client
	raw        string
	identity   ArchiveIdentity
	readBudget rangeBudget

	mu      sync.Mutex
	catalog ArchiveDescriptor
}

// Size is the archive length in bytes.
func (r *Reader) Size() int64 { return r.identity.Size }

// URL returns the source URL without query parameters for diagnostics.
func (r *Reader) URL() string {
	parsed, err := url.Parse(r.raw)
	if err != nil {
		return ""
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.User = nil
	return parsed.String()
}

// ReadAt requests the exact slice without reading adjacent data.
func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if off < 0 || len(p) > maxReadAt {
		return 0, errors.New("invalid read range")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= r.Size() {
		return 0, io.EOF
	}
	length := min(int64(len(p)), r.Size()-off)
	if length == r.Size() {
		return 0, errors.New("refusing a range covering the whole archive")
	}
	if _, err := r.fetch(r.ctx, off, p[:length], &r.readBudget); err != nil {
		return 0, err
	}
	if length < int64(len(p)) {
		return int(length), io.EOF
	}
	return len(p), nil
}

// Entry is one safe archive member, in the legacy List format.
type Entry struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	Compressed int64  `json:"compressed"`
	Method     uint16 `json:"-"`
}

// List returns the validated catalog in the legacy entry format.
func List(ctx context.Context, reader *Reader) ([]Entry, error) {
	catalog, err := reader.describe(ctx)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, len(catalog.members))
	for i, record := range catalog.members {
		member := record.descriptor
		entries[i] = Entry{member.Name, member.Size, member.Compressed, member.Method}
	}
	return entries, nil
}

// Open returns a checksum-verifying reader for one member of this Reader's
// archive version. The caller must read to EOF to verify the checksum.
func (r *Reader) Open(name string) (io.ReadCloser, error) {
	catalog, err := r.describe(r.ctx)
	if err != nil {
		return nil, err
	}
	member, ok := catalog.member(name)
	if !ok {
		return nil, errors.New("archive member not found")
	}
	return r.openMember(member)
}

func (r *Reader) describe(ctx context.Context) (ArchiveDescriptor, error) {
	// List has its own context in addition to the Reader lifetime.
	deadline := time.Now().Add(metadataTimeout)
	if limit, ok := r.ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()

	if err := r.ctx.Err(); err != nil {
		return ArchiveDescriptor{}, err
	}
	if err := ctx.Err(); err != nil {
		return ArchiveDescriptor{}, err
	}
	r.mu.Lock()
	catalog := r.catalog
	r.mu.Unlock()
	if catalog.index != nil {
		return catalog, nil
	}

	catalog, err := r.readDirectory(ctx)
	if err != nil {
		return ArchiveDescriptor{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.catalog.index == nil {
		r.catalog = catalog
	}
	return r.catalog, nil
}

func nameKey(name string) string { return strings.ToLower(strings.TrimSuffix(name, "/")) }

func safeName(name string) error {
	path := strings.TrimSuffix(name, "/")
	if len(name) > maxPathBytes || path == "." || !fs.ValidPath(path) ||
		strings.ContainsAny(path, "\\:") || strings.ContainsFunc(path, unicode.IsControl) {
		return errors.New("archive contains an unsafe path")
	}
	return nil
}
