package ziprange

import (
	"archive/zip"
	"compress/flate"
	"context"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"net/http"
	"time"
)

// OpenMember pins extraction to the inspected archive and member descriptor.
func OpenMember(ctx context.Context, client *http.Client, url string, expected MemberDescriptor) (io.ReadCloser, error) {
	reader, err := Open(ctx, client, url)
	if err != nil {
		return nil, err
	}
	if reader.identity != expected.Archive {
		return nil, ErrChanged
	}
	catalog, err := reader.describe(ctx)
	if err != nil {
		return nil, err
	}
	record, ok := catalog.member(expected.Name)
	if !ok || record.descriptor != expected {
		return nil, ErrChanged
	}
	return reader.openMember(record)
}

func (r *Reader) openMember(record memberRecord) (io.ReadCloser, error) {
	member := record.descriptor
	if member.Size <= 0 || member.Compressed <= 0 {
		return nil, errors.New("selected archive member is empty")
	}
	ctx, cancel := context.WithTimeout(r.ctx, 2*time.Hour)
	budget := &rangeBudget{
		bytes:    member.Compressed + 256<<10,
		requests: (int(member.Compressed/maxReadAt) + 10) * maxRequestHops,
	}
	offset, err := r.localDataOffset(ctx, record, budget)
	if err != nil {
		cancel()
		return nil, err
	}
	payload := &memberRange{reader: r, ctx: ctx, end: offset + member.Compressed, offset: offset, budget: budget}
	var unpacked io.ReadCloser = io.NopCloser(payload)
	if member.Method == zip.Deflate {
		unpacked = flate.NewReader(payload)
	}
	return &verifiedMember{
		ctx: ctx, cancel: cancel, data: unpacked, payload: payload, checksum: crc32.NewIEEE(),
		size: member.Size, crc: member.CRC32,
	}, nil
}

func (r *Reader) localDataOffset(ctx context.Context, record memberRecord, budget *rangeBudget) (int64, error) {
	member := record.descriptor
	head := make([]byte, 30)
	if _, err := r.fetch(ctx, member.Offset, head, budget); err != nil {
		return 0, err
	}
	if u32(head) != 0x04034b50 || u16(head[6:]) != record.flags || u16(head[8:]) != member.Method ||
		int(u16(head[26:])) != len(member.Name) {
		return 0, errInvalidArchive
	}
	start := member.Offset + int64(len(head))
	extra := int(u16(head[28:]))
	size := int64(len(member.Name) + extra)
	if record.boundary-start < size+member.Compressed {
		return 0, errInvalidArchive
	}
	fields := make([]byte, size)
	if _, err := r.fetch(ctx, start, fields, budget); err != nil {
		return 0, err
	}
	if string(fields[:len(member.Name)]) != member.Name {
		return 0, errInvalidArchive
	}
	if record.flags&8 == 0 {
		size, compressed := uint64(u32(head[22:])), uint64(u32(head[18:]))
		if err := expandZIP64(fields[len(member.Name):], &size, &compressed); err != nil {
			return 0, err
		}
		if size > math.MaxInt64 || compressed > math.MaxInt64 ||
			int64(size) != member.Size || int64(compressed) != member.Compressed || u32(head[14:]) != member.CRC32 {
			return 0, errInvalidArchive
		}
	}
	return start + size, nil
}

type memberRange struct {
	reader      *Reader
	ctx         context.Context
	end, offset int64
	budget      *rangeBudget
	chunk       []byte
	consumed    int
}

func (r *memberRange) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.consumed == len(r.chunk) {
		if r.offset == r.end {
			return 0, io.EOF
		}
		length := min(int64(maxReadAt), r.end-r.offset)
		if int64(cap(r.chunk)) < length {
			r.chunk = make([]byte, length)
		}
		r.chunk = r.chunk[:length]
		if _, err := r.reader.fetch(r.ctx, r.offset, r.chunk, r.budget); err != nil {
			return 0, err
		}
		r.offset += length
		r.consumed = 0
	}
	n := copy(p, r.chunk[r.consumed:])
	r.consumed += n
	return n, nil
}

func (r *memberRange) ReadByte() (byte, error) {
	var one [1]byte
	_, err := r.Read(one[:])
	return one[0], err
}

type verifiedMember struct {
	ctx        context.Context
	cancel     context.CancelFunc
	data       io.ReadCloser
	payload    *memberRange
	checksum   hash.Hash32
	size, read int64
	crc        uint32
}

func (r *verifiedMember) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > r.size-r.read+1 {
		p = p[:r.size-r.read+1]
	}
	n, err := r.data.Read(p)
	r.read += int64(n)
	if r.read > r.size {
		return 0, zip.ErrFormat
	}
	_, _ = r.checksum.Write(p[:n])
	if err == io.EOF {
		if r.read != r.size || r.payload.offset != r.payload.end || r.payload.consumed != len(r.payload.chunk) {
			return n, zip.ErrFormat
		}
		if r.checksum.Sum32() != r.crc {
			return n, zip.ErrChecksum
		}
	}
	return n, err
}

func (r *verifiedMember) Close() error {
	r.cancel()
	return r.data.Close()
}
