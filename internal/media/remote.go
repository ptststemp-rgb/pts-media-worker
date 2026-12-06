package media

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Remote probing uses bounded container ranges and rejects full responses.
const (
	remoteBudget       = 12 << 20
	remoteMaxRequests  = 128
	remoteMaxStreams   = 64
	remoteRequestLimit = 8 * time.Second
	remoteProbeLimit   = 20 * time.Second
	mp4MoovLimit       = 8 << 20
	mkvFirstWindow     = 1 << 20
	mkvWindow          = 4 << 20
)

// ErrRemoteUnsupported means the source did not expose enough metadata within
// the range budget; callers fall back to the managed worker.
var ErrRemoteUnsupported = errors.New("remote metadata is not available")

type remoteFile struct {
	ctx          context.Context
	client       *http.Client
	raw          string
	effectiveURL string
	etag         string
	lastModified string
	size         int64
	read         int64
	requests     int
}

// rangeFile is the bounded random-access view used by the container parsers.
// remoteFile serves it over validated HTTP ranges; archive probes serve a
// bounded in-memory member prefix.
type rangeFile interface {
	Size() int64
	ReadAt(p []byte, off int64) (int, error)
}

// Size reports the verified object length.
func (f *remoteFile) Size() int64 { return f.size }

type contentRange struct {
	start int64
	end   int64
	total int64
}

func parseContentRange(value string) (contentRange, error) {
	var out contentRange
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "bytes ") {
		return out, ErrRemoteUnsupported
	}
	value = strings.TrimPrefix(value, "bytes ")
	parts := strings.Split(value, "/")
	if len(parts) != 2 || parts[1] == "*" {
		return out, ErrRemoteUnsupported
	}
	bounds := strings.Split(parts[0], "-")
	if len(bounds) != 2 {
		return out, ErrRemoteUnsupported
	}
	start, err := strconv.ParseInt(bounds[0], 10, 64)
	if err != nil || start < 0 {
		return out, ErrRemoteUnsupported
	}
	end, err := strconv.ParseInt(bounds[1], 10, 64)
	if err != nil || end < start {
		return out, ErrRemoteUnsupported
	}
	total, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || total <= end {
		return out, ErrRemoteUnsupported
	}
	return contentRange{start: start, end: end, total: total}, nil
}

func (f *remoteFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || len(p) == 0 {
		return 0, errors.New("invalid remote read")
	}
	if off >= f.size {
		return 0, io.EOF
	}
	want := len(p)
	if int64(want) > f.size-off {
		p = p[:f.size-off]
	}
	n, err := f.readRange(p, off)
	if err == nil && n < want {
		err = io.EOF
	}
	return n, err
}

func (f *remoteFile) readRange(p []byte, off int64) (int, error) {
	if f.requests >= remoteMaxRequests || f.read+int64(len(p)) > remoteBudget {
		return 0, ErrRemoteUnsupported
	}
	f.requests++
	ctx, cancel := context.WithTimeout(f.ctx, remoteRequestLimit)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, f.raw, nil)
	if err != nil {
		return 0, err
	}
	last := off + int64(len(p)) - 1
	request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", off, last))
	request.Header.Set("Accept-Encoding", "identity")
	if f.size == 0 {
		request.Header.Set("Cache-Control", "no-cache")
	} else if strongETag(f.etag) {
		request.Header.Set("If-Match", f.etag)
	}
	response, err := f.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if err := f.validateRange(response, request, off, last); err != nil {
		return 0, err
	}
	read, err := io.ReadFull(response.Body, p)
	f.read += int64(read)
	if err != nil {
		return read, fmt.Errorf("remote range was incomplete: %w", err)
	}
	if response.ContentLength < 0 {
		// With no framing length, confirm EOF without exceeding the read budget.
		if f.read == remoteBudget {
			return read, ErrRemoteUnsupported
		}
		var extra [1]byte
		n, err := io.ReadFull(response.Body, extra[:])
		f.read += int64(n)
		if err != io.EOF {
			return read, ErrRemoteUnsupported
		}
	}
	return read, nil
}

func (f *remoteFile) validateRange(response *http.Response, request *http.Request, off, last int64) error {
	encoding := response.Header.Values("Content-Encoding")
	ranges := response.Header.Values("Content-Range")
	if response.StatusCode != http.StatusPartialContent || len(ranges) != 1 || response.Uncompressed ||
		len(encoding) > 1 || (len(encoding) == 1 && !strings.EqualFold(encoding[0], "identity")) ||
		(response.ContentLength >= 0 && response.ContentLength != last-off+1) {
		return ErrRemoteUnsupported
	}
	span, err := parseContentRange(ranges[0])
	if err != nil || span.start != off || span.end != last || span.total < 8 {
		return ErrRemoteUnsupported
	}
	if response.Request != nil {
		request = response.Request
	}
	effectiveURL := request.URL.String()
	if len(response.Header.Values("ETag")) > 1 || len(response.Header.Values("Last-Modified")) > 1 {
		return ErrRemoteUnsupported
	}
	etag := response.Header.Get("ETag")
	lastModified := response.Header.Get("Last-Modified")
	if f.size == 0 {
		f.size, f.effectiveURL, f.etag, f.lastModified = span.total, effectiveURL, etag, lastModified
	} else if span.total != f.size || effectiveURL != f.effectiveURL || etag != f.etag || lastModified != f.lastModified {
		return ErrRemoteUnsupported
	}
	return nil
}

func strongETag(tag string) bool {
	if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return false
	}
	for i := 1; i < len(tag)-1; i++ {
		if tag[i] < '!' || tag[i] == '"' || tag[i] == 0x7f {
			return false
		}
	}
	return true
}

// RemoteProbe detects audio using bounded range reads. Probe.Format.Size is
// the verified object length; the second return value counts bytes read.
func RemoteProbe(ctx context.Context, client *http.Client, raw string) (Probe, int64, error) {
	return RemoteProbeWithCache(ctx, client, raw, nil)
}

// RemoteProbeWithCache first revalidates the current source with a one-byte
// range. Only a strong ETag permits reuse, scoped to the requested and final
// URLs and verified length. The cache callback receives a digest, not a URL.
func RemoteProbeWithCache(ctx context.Context, client *http.Client, raw string,
	reuse func(context.Context, string, func() (Probe, error)) (Probe, error),
) (Probe, int64, error) {
	if client == nil {
		return Probe{}, 0, errors.New("remote probe client is not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, remoteProbeLimit)
	defer cancel()
	file := &remoteFile{ctx: ctx, client: client, raw: raw}
	if _, err := file.readRange(make([]byte, 1), 0); err != nil {
		return Probe{}, file.read, err
	}
	inspect := func() (Probe, error) { return probeRemoteFile(file) }
	var probe Probe
	var err error
	if reuse != nil && strongETag(file.etag) {
		identity := fmt.Sprintf("%s\x00%s\x00%d\x00%s", file.raw, file.effectiveURL, file.size, file.etag)
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(identity)))
		probe, err = reuse(ctx, key, inspect)
	} else {
		probe, err = inspect()
	}
	if err == nil {
		probe.Format.Size = strconv.FormatInt(file.size, 10)
	}
	return probe, file.read, err
}

func probeRemoteFile(file *remoteFile) (Probe, error) {
	head := make([]byte, 12)
	if _, err := file.ReadAt(head, 0); err != nil {
		return Probe{}, err
	}
	var probe Probe
	var err error
	switch {
	case string(head[4:8]) == "ftyp":
		probe, err = probeMP4(file)
	case binary.BigEndian.Uint32(head[0:4]) == 0x1a45dfa3:
		probe, err = probeMatroska(file)
	default:
		err = ErrRemoteUnsupported
	}
	if err != nil {
		return Probe{}, err
	}
	return sanitizeRemoteProbe(probe)
}

// sanitizeRemoteProbe keeps remote caching bounded even after a partial parse.
func sanitizeRemoteProbe(probe Probe) (Probe, error) {
	for i := range probe.Streams {
		stream := &probe.Streams[i]
		if len(stream.CodecName) > 128 || len(stream.Tags.Language) > 128 {
			return Probe{}, ErrRemoteUnsupported
		}
		// Trimmed Matroska fields must not retain an entire range in the cache.
		stream.CodecName = strings.Clone(stream.CodecName)
		stream.Tags.Language = strings.Clone(stream.Tags.Language)
	}
	return probe, nil
}

type mp4Box struct {
	typ  string
	data []byte
}

func mp4Boxes(data []byte) ([]mp4Box, error) {
	var boxes []mp4Box
	for off := 0; off < len(data); {
		if len(data)-off < 8 {
			if allZero(data[off:]) {
				break
			}
			return nil, errors.New("truncated MP4 box")
		}
		size := int64(binary.BigEndian.Uint32(data[off : off+4]))
		typ := string(data[off+4 : off+8])
		header := int64(8)
		if size == 1 {
			if len(data)-off < 16 {
				return nil, errors.New("truncated MP4 box")
			}
			size = int64(binary.BigEndian.Uint64(data[off+8 : off+16]))
			header = 16
		} else if size == 0 {
			size = int64(len(data) - off)
		}
		if size < header || size > int64(len(data)-off) {
			return nil, errors.New("invalid MP4 box size")
		}
		boxes = append(boxes, mp4Box{typ: typ, data: data[off+int(header) : off+int(size)]})
		off += int(size)
	}
	return boxes, nil
}

func allZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}

func probeMP4(file rangeFile) (Probe, error) {
	moov, err := findMP4Moov(file)
	if err != nil {
		return Probe{}, err
	}
	return parseMP4Moov(moov)
}

func findMP4Moov(file rangeFile) ([]byte, error) {
	for off := int64(0); off < file.Size(); {
		header := make([]byte, 16)
		if remaining := file.Size() - off; remaining < int64(len(header)) {
			header = header[:remaining]
		}
		n, err := file.ReadAt(header, off)
		if err != nil {
			return nil, err
		}
		if n < 8 {
			return nil, errors.New("truncated MP4 box")
		}
		size := int64(binary.BigEndian.Uint32(header[0:4]))
		typ := string(header[4:8])
		headerSize := int64(8)
		if size == 1 {
			if n < 16 {
				return nil, errors.New("truncated MP4 box")
			}
			size = int64(binary.BigEndian.Uint64(header[8:16]))
			headerSize = 16
		} else if size == 0 {
			size = file.Size() - off
		}
		if size < headerSize || size > file.Size()-off {
			return nil, errors.New("invalid MP4 box size")
		}
		if typ == "moov" {
			if size-headerSize > mp4MoovLimit {
				return nil, ErrRemoteUnsupported
			}
			payload := make([]byte, size-headerSize)
			if _, err := file.ReadAt(payload, off+headerSize); err != nil {
				return nil, err
			}
			return payload, nil
		}
		off += size
	}
	return nil, ErrRemoteUnsupported
}

func parseMP4Moov(data []byte) (Probe, error) {
	var probe Probe
	boxes, err := mp4Boxes(data)
	if err != nil {
		return probe, err
	}
	for _, box := range boxes {
		if box.typ != "trak" {
			continue
		}
		stream, ok, err := parseMP4Track(box.data)
		if err != nil {
			return probe, err
		}
		if ok {
			if len(probe.Streams) == remoteMaxStreams {
				return Probe{}, ErrRemoteUnsupported
			}
			stream.Index = len(probe.Streams)
			probe.Streams = append(probe.Streams, stream)
		}
	}
	if len(probe.Streams) == 0 {
		return Probe{}, errors.New("no audio track was detected")
	}
	return probe, nil
}

type probeStream = ProbeStream

func parseMP4Track(data []byte) (probeStream, bool, error) {
	var stream probeStream
	boxes, err := mp4Boxes(data)
	if err != nil {
		return stream, false, err
	}
	var mdia []byte
	for _, box := range boxes {
		if box.typ == "mdia" {
			mdia = box.data
			break
		}
	}
	if mdia == nil {
		return stream, false, nil
	}
	boxes, err = mp4Boxes(mdia)
	if err != nil {
		return stream, false, err
	}
	audio := false
	var language string
	var stsd []byte
	for _, box := range boxes {
		switch box.typ {
		case "hdlr":
			if len(box.data) >= 12 {
				audio = string(box.data[8:12]) == "soun"
			}
		case "mdhd":
			language = parseMP4Language(box.data)
		case "minf":
			children, err := mp4Boxes(box.data)
			if err != nil {
				return stream, false, err
			}
			for _, child := range children {
				if child.typ == "stbl" {
					stbl, err := mp4Boxes(child.data)
					if err != nil {
						return stream, false, err
					}
					for _, element := range stbl {
						if element.typ == "stsd" {
							stsd = element.data
						}
					}
				}
			}
		}
	}
	if !audio {
		return stream, false, nil
	}
	stream.CodecType = "audio"
	stream.Tags.Language = language
	if codec, channels, bitrate := parseMP4SampleDescription(stsd); codec != "" || channels > 0 {
		stream.CodecName = codec
		stream.Channels = channels
		if bitrate > 0 {
			stream.BitRate = strconv.Itoa(bitrate)
		}
	}
	return stream, true, nil
}

func parseMP4Language(data []byte) string {
	if len(data) < 4 {
		return ""
	}
	version := data[0]
	offset := 20
	if version == 1 {
		offset = 32
	}
	if len(data) < offset+2 {
		return ""
	}
	packed := binary.BigEndian.Uint16(data[offset : offset+2])
	if packed == 0 || packed == 0x7fff {
		return ""
	}
	code := []byte{
		byte((packed>>10)&0x1f) + 0x60,
		byte((packed>>5)&0x1f) + 0x60,
		byte(packed&0x1f) + 0x60,
	}
	if string(code) == "und" {
		return ""
	}
	return string(code)
}

func parseMP4SampleDescription(data []byte) (string, int, int) {
	if len(data) < 16 {
		return "", 0, 0
	}
	count := binary.BigEndian.Uint32(data[4:8])
	if count == 0 || len(data) < 16 {
		return "", 0, 0
	}
	entrySize := int(binary.BigEndian.Uint32(data[8:12]))
	if entrySize < 16 || len(data) < 8+entrySize {
		return "", 0, 0
	}
	sample := data[8 : 8+entrySize]
	format := strings.ToLower(string(sample[4:8]))
	codec := mp4Codec(format)
	channels := 0
	if len(sample) >= 18 {
		channels = int(binary.BigEndian.Uint16(sample[16:18]))
	}
	bitrate := 0
	if len(sample) >= 36 {
		children, err := mp4Boxes(sample[28:])
		if err == nil {
			for _, child := range children {
				if child.typ == "btrt" && len(child.data) >= 12 {
					bitrate = int(binary.BigEndian.Uint32(child.data[8:12]))
					break
				}
			}
		}
	}
	return codec, channels, bitrate
}

func mp4Codec(format string) string {
	switch format {
	case "mp4a":
		return "aac"
	case "ac-3":
		return "ac3"
	case "ec-3":
		return "eac3"
	case "opus":
		return "opus"
	case "flac":
		return "flac"
	case "alac":
		return "alac"
	case "dtsc", "dtsh", "dtsl":
		return "dts"
	default:
		return format
	}
}

func probeMatroska(file rangeFile) (Probe, error) {
	for _, window := range []int64{mkvFirstWindow, mkvWindow} {
		size := file.Size()
		if size > window {
			size = window
		}
		data := make([]byte, size)
		if _, err := file.ReadAt(data, 0); err != nil {
			return Probe{}, err
		}
		if tracks, ok := findMKVTracks(data); ok {
			return parseMKVTracks(tracks)
		}
		if file.Size() <= window {
			break
		}
	}
	return Probe{}, ErrRemoteUnsupported
}

type ebmlElement struct {
	id      uint64
	payload []byte
}

func ebmlVint(data []byte, off int) (uint64, int, bool) {
	if off < 0 || off >= len(data) {
		return 0, 0, false
	}
	first := data[off]
	if first == 0 {
		return 0, 0, false
	}
	length := 1
	for mask := byte(0x80); mask > 0; mask >>= 1 {
		if first&mask != 0 {
			break
		}
		length++
	}
	if length > 8 || off+length > len(data) {
		return 0, 0, false
	}
	value := uint64(first)
	for index := 1; index < length; index++ {
		value = value<<8 | uint64(data[off+index])
	}
	return value, length, true
}

func ebmlSize(data []byte, off int) (uint64, int, bool, bool) {
	value, length, ok := ebmlVint(data, off)
	if !ok {
		return 0, 0, false, false
	}
	bits := 7 * uint(length)
	mask := uint64(1) << bits
	value &= mask - 1
	unknown := value == mask-1
	return value, length, unknown, true
}

func ebmlChildren(data []byte, start, end int, visit func(id uint64, payload []byte) bool) error {
	for off := start; off+2 <= end; {
		id, idLength, ok := ebmlVint(data[:end], off)
		if !ok {
			return errors.New("invalid EBML element id")
		}
		size, sizeLength, unknown, ok := ebmlSize(data[:end], off+idLength)
		if !ok {
			return errors.New("invalid EBML element size")
		}
		payload := off + idLength + sizeLength
		if payload > end {
			return nil
		}
		stop := false
		if unknown || (size > uint64(end-payload) && id == 0x18538067) {
			if id != 0x18538067 {
				return nil
			}
			if visit(id, data[payload:end]) {
				stop = true
			}
			off = end
		} else {
			if size > uint64(end-payload) {
				return nil
			}
			if visit(id, data[payload:payload+int(size)]) {
				stop = true
			}
			off = payload + int(size)
		}
		if stop {
			return nil
		}
	}
	return nil
}

func findMKVTracks(data []byte) ([]byte, bool) {
	var tracks []byte
	err := ebmlChildren(data, 0, len(data), func(id uint64, payload []byte) bool {
		if id != 0x18538067 {
			return false
		}
		nestedErr := ebmlChildren(payload, 0, len(payload), func(id uint64, payload []byte) bool {
			if id == 0x1654ae6b {
				tracks = payload
				return true
			}
			return id == 0x1f43b675
		})
		if nestedErr != nil {
			return true
		}
		return true
	})
	if err != nil || tracks == nil {
		return nil, false
	}
	return tracks, true
}

func parseMKVTracks(data []byte) (Probe, error) {
	var probe Probe
	err := ebmlChildren(data, 0, len(data), func(id uint64, payload []byte) bool {
		if id != 0xae {
			return false
		}
		if stream, ok := parseMKVTrack(payload); ok {
			stream.Index = len(probe.Streams)
			probe.Streams = append(probe.Streams, stream)
			return len(probe.Streams) > remoteMaxStreams
		}
		return false
	})
	if err != nil {
		return Probe{}, err
	}
	if len(probe.Streams) > remoteMaxStreams {
		return Probe{}, ErrRemoteUnsupported
	}
	if len(probe.Streams) == 0 {
		return Probe{}, errors.New("no audio track was detected")
	}
	return probe, nil
}

func parseMKVTrack(data []byte) (probeStream, bool) {
	var stream probeStream
	audio := false
	codec := ""
	language := ""
	ietf := ""
	channels := 0
	err := ebmlChildren(data, 0, len(data), func(id uint64, payload []byte) bool {
		switch id {
		case 0x83:
			audio = ebmlUint(payload) == 2
		case 0x86:
			codec = ebmlString(payload)
		case 0x22b59c:
			language = ebmlString(payload)
		case 0x22b59d:
			ietf = ebmlString(payload)
		case 0xe1:
			_ = ebmlChildren(payload, 0, len(payload), func(id uint64, payload []byte) bool {
				if id == 0x9f {
					channels = int(ebmlUint(payload))
				}
				return false
			})
		}
		return false
	})
	if err != nil || !audio {
		return stream, false
	}
	if ietf != "" {
		language = ietf
	}
	stream.CodecType = "audio"
	stream.CodecName = mkvCodec(codec)
	stream.Channels = channels
	stream.Tags.Language = language
	return stream, true
}

func ebmlUint(data []byte) uint64 {
	if len(data) > 8 {
		data = data[len(data)-8:]
	}
	var value uint64
	for _, b := range data {
		value = value<<8 | uint64(b)
	}
	return value
}

func ebmlString(data []byte) string {
	return strings.TrimRight(string(data), "\x00 \t\r\n")
}

func mkvCodec(codec string) string {
	codec = strings.ToUpper(strings.TrimSpace(codec))
	switch {
	case strings.HasPrefix(codec, "A_AAC"):
		return "aac"
	case codec == "A_AC3":
		return "ac3"
	case codec == "A_EAC3":
		return "eac3"
	case codec == "A_OPUS":
		return "opus"
	case codec == "A_FLAC":
		return "flac"
	case strings.HasPrefix(codec, "A_DTS"):
		return "dts"
	case codec == "A_TRUEHD":
		return "truehd"
	case codec == "A_MPEG/L3":
		return "mp3"
	case codec == "A_VORBIS":
		return "vorbis"
	default:
		return strings.ToLower(codec)
	}
}
