package ziprange

import (
	"archive/zip"
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"math"
	"slices"
	"strings"
)

const (
	directorySignature = 0x02014b50
	endSignature       = 0x06054b50
	end64Signature     = 0x06064b50
	locatorSignature   = 0x07064b50
	maxDirectory       = 12 << 20
	maxArchivePayload  = 128 << 30
)

var errInvalidArchive = errors.New("invalid or unsupported ZIP metadata")

type memberRecord struct {
	descriptor MemberDescriptor
	flags      uint16
	boundary   int64
	directory  bool
}

type centralDirectory struct {
	offset, size, count uint64
}

func (r *Reader) readDirectory(ctx context.Context) (ArchiveDescriptor, error) {
	budget := &rangeBudget{bytes: maxDirectory + 512<<10, requests: 128}
	end, err := r.findEnd(ctx, budget)
	if err != nil {
		return ArchiveDescriptor{}, err
	}
	directory, err := r.directoryBounds(ctx, end, budget)
	if err != nil {
		return ArchiveDescriptor{}, err
	}
	data := make([]byte, int(directory.size))
	for read := 0; read < len(data); {
		length := min(maxReadAt, len(data)-read)
		if _, err := r.fetch(ctx, int64(directory.offset)+int64(read), data[read:read+length], budget); err != nil {
			return ArchiveDescriptor{}, err
		}
		read += length
	}
	return catalogMembers(ctx, r.identity, directory, data)
}

type endRecord struct {
	offset int64
	data   []byte
}

func (r *Reader) findEnd(ctx context.Context, budget *rangeBudget) (endRecord, error) {
	const fixed, longest = 22, 22 + math.MaxUint16
	if r.Size() <= fixed {
		return endRecord{}, errInvalidArchive
	}
	// Most archives have no comment. Fetch exactly the fixed end record
	// first so metadata scans do not touch stored or compressed payloads.
	for length := int64(fixed); ; length = min(length*4, longest, r.Size()-1) {
		tail := make([]byte, length)
		offset := r.Size() - length
		if _, err := r.fetch(ctx, offset, tail, budget); err != nil {
			return endRecord{}, err
		}
		for i := len(tail) - fixed; i >= 0; i-- {
			if u32(tail[i:]) == endSignature && int(u16(tail[i+20:])) == len(tail)-i-fixed {
				return endRecord{offset + int64(i), tail[i : i+fixed]}, nil
			}
		}
		if length >= min(longest, r.Size()-1) {
			return endRecord{}, errInvalidArchive
		}
	}
}

func (r *Reader) directoryBounds(ctx context.Context, end endRecord, budget *rangeBudget) (centralDirectory, error) {
	if u16(end.data[4:]) != 0 || u16(end.data[6:]) != 0 || u16(end.data[8:]) != u16(end.data[10:]) {
		return centralDirectory{}, errInvalidArchive
	}
	d := centralDirectory{uint64(u32(end.data[16:])), uint64(u32(end.data[12:])), uint64(u16(end.data[10:]))}
	boundary := uint64(end.offset)
	if d.count == math.MaxUint16 || d.offset == math.MaxUint32 || d.size == math.MaxUint32 {
		if end.offset < 20 {
			return centralDirectory{}, errInvalidArchive
		}
		locator := make([]byte, 20)
		if _, err := r.fetch(ctx, end.offset-20, locator, budget); err != nil {
			return centralDirectory{}, err
		}
		boundary = u64(locator[8:])
		if u32(locator) != locatorSignature || u32(locator[4:]) != 0 || u32(locator[16:]) != 1 ||
			end.offset < 20+56 || boundary > uint64(end.offset-20-56) {
			return centralDirectory{}, errInvalidArchive
		}
		data := make([]byte, 56)
		if _, err := r.fetch(ctx, int64(boundary), data, budget); err != nil {
			return centralDirectory{}, err
		}
		if u32(data) != end64Signature || u64(data[4:]) < 44 ||
			u64(data[4:])+12 != uint64(end.offset-20)-boundary ||
			u32(data[16:]) != 0 || u32(data[20:]) != 0 || u64(data[24:]) != u64(data[32:]) {
			return centralDirectory{}, errInvalidArchive
		}
		d = centralDirectory{u64(data[48:]), u64(data[40:]), u64(data[32:])}
	}
	if d.count == 0 || d.count > maxEntries || d.size < d.count*46 || d.size > maxDirectory ||
		d.offset > boundary || d.size != boundary-d.offset {
		return centralDirectory{}, errInvalidArchive
	}
	return d, nil
}

func catalogMembers(ctx context.Context, identity ArchiveIdentity, directory centralDirectory, data []byte) (ArchiveDescriptor, error) {
	catalog := ArchiveDescriptor{identity: identity, index: make(map[string]int)}
	seen := make(map[string]bool)
	records := make([]memberRecord, 0, int(directory.count))
	var unpacked int64
	for range directory.count {
		if err := ctx.Err(); err != nil {
			return ArchiveDescriptor{}, err
		}
		record, next, err := centralMember(identity, data)
		if err != nil {
			return ArchiveDescriptor{}, err
		}
		data = next
		key := nameKey(record.descriptor.Name)
		if seen[key] || record.descriptor.Size > maxArchivePayload-unpacked {
			return ArchiveDescriptor{}, errInvalidArchive
		}
		seen[key] = true
		unpacked += record.descriptor.Size
		records = append(records, record)
	}
	if len(data) != 0 {
		return ArchiveDescriptor{}, errInvalidArchive
	}
	slices.SortFunc(records, func(a, b memberRecord) int {
		switch {
		case a.descriptor.Offset < b.descriptor.Offset:
			return -1
		case a.descriptor.Offset > b.descriptor.Offset:
			return 1
		default:
			return 0
		}
	})
	for i, record := range records {
		boundary := int64(directory.offset)
		if i+1 < len(records) {
			boundary = records[i+1].descriptor.Offset
		}
		member := record.descriptor
		if boundary-member.Offset < 30+int64(len(member.Name))+member.Compressed {
			return ArchiveDescriptor{}, errInvalidArchive
		}
		if !record.directory {
			record.boundary = boundary
			catalog.index[nameKey(member.Name)] = len(catalog.members)
			catalog.members = append(catalog.members, record)
		}
	}
	return catalog, nil
}

func centralMember(identity ArchiveIdentity, data []byte) (memberRecord, []byte, error) {
	if len(data) < 46 || u32(data) != directorySignature || u16(data[34:]) != 0 {
		return memberRecord{}, nil, errInvalidArchive
	}
	flags, method := u16(data[8:]), u16(data[10:])
	// Support ordinary Store/Deflate options, data descriptors and UTF-8.
	if flags&^uint16(0x080e) != 0 || (method != zip.Store && method != zip.Deflate) {
		return memberRecord{}, nil, errors.New("archive contains an encrypted or unsupported member")
	}
	nameEnd := 46 + int(u16(data[28:]))
	extraEnd := nameEnd + int(u16(data[30:]))
	end := extraEnd + int(u16(data[32:]))
	if end > len(data) {
		return memberRecord{}, nil, errInvalidArchive
	}
	name := string(data[46:nameEnd])
	if err := safeName(name); err != nil {
		return memberRecord{}, nil, err
	}
	if mode := fs.FileMode(u32(data[38:]) >> 16 & 0170000); mode != 0 && mode != 0100000 && mode != 0040000 {
		return memberRecord{}, nil, errors.New("archive contains a non-file member")
	}
	size, compressed, offset := uint64(u32(data[24:])), uint64(u32(data[20:])), uint64(u32(data[42:]))
	if err := expandZIP64(data[nameEnd:extraEnd], &size, &compressed, &offset); err != nil {
		return memberRecord{}, nil, err
	}
	isDir := strings.HasSuffix(name, "/")
	if offset > uint64(identity.Size) || size > maxUnpacked || compressed > maxUnpacked ||
		(method == zip.Store && compressed != size) || (!isDir && compressed == 0 && size != 0) ||
		size > compressed*maxRatio || (isDir && (size != 0 || compressed != 0)) {
		return memberRecord{}, nil, errors.New("archive member exceeds size or expansion limits")
	}
	record := memberRecord{descriptor: MemberDescriptor{
		Archive: identity, Name: name, Offset: int64(offset), Size: int64(size),
		Compressed: int64(compressed), Method: method, CRC32: u32(data[16:]),
	}, flags: flags, directory: isDir}
	return record, data[end:], nil
}

func expandZIP64(extra []byte, fields ...*uint64) error {
	var extended []byte
	for len(extra) > 0 {
		if len(extra) < 4 || int(u16(extra[2:])) > len(extra)-4 {
			return errInvalidArchive
		}
		end := 4 + int(u16(extra[2:]))
		if u16(extra) == 1 {
			if extended != nil {
				return errInvalidArchive
			}
			extended = extra[4:end]
		}
		extra = extra[end:]
	}
	for _, field := range fields {
		if *field != math.MaxUint32 {
			continue
		}
		if len(extended) < 8 {
			return errInvalidArchive
		}
		*field, extended = u64(extended), extended[8:]
	}
	return nil
}

func u16(data []byte) uint16 { return binary.LittleEndian.Uint16(data) }
func u32(data []byte) uint32 { return binary.LittleEndian.Uint32(data) }
func u64(data []byte) uint64 { return binary.LittleEndian.Uint64(data) }
