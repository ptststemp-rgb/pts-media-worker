package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"ptslibrary/internal/media"
)

const sourceIdleTimeout = 45 * time.Second
const scratchHeadroom = 256 << 20

type sourceReader struct {
	io.Reader
	idle *time.Timer
}

func (r *sourceReader) Read(buffer []byte) (int, error) {
	n, err := r.Reader.Read(buffer)
	if n > 0 {
		r.idle.Reset(sourceIdleTimeout)
	}
	return n, err
}

func writeSource(target string, source io.Reader, expected int64) error {
	return writeSourceProgress(target, source, expected, nil)
}

func writeSourceProgress(target string, source io.Reader, expected int64, report func(done, total int64, rate float64)) error {
	free, err := media.AvailableBytes(filepath.Dir(target))
	if err != nil {
		return errors.New("worker scratch space is unavailable")
	}
	limit := min(int64(maxDownload), free-scratchHeadroom)
	if limit <= 0 || expected > limit || expected == 0 {
		return errors.New("source exceeds worker scratch capacity or is empty")
	}
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("could not create worker scratch file")
	}
	copyErr := copyExactSource(file, newProgressReader(source, expected, report), expected, limit)
	var syncErr error
	if copyErr == nil {
		syncErr = file.Sync()
	}
	if err := errors.Join(copyErr, syncErr, file.Close()); err != nil {
		_ = os.Remove(target)
		return errors.New("source download was incomplete, larger than expected, or invalid")
	}
	return nil
}

func copyExactSource(dst io.Writer, src io.Reader, expected, limit int64) error {
	if expected > 0 {
		limit = min(limit, expected)
	}
	written, err := io.Copy(dst, io.LimitReader(src, limit))
	if err != nil {
		return err
	}
	if written == 0 || (expected > 0 && written != expected) {
		return io.ErrUnexpectedEOF
	}
	var extra [1]byte
	if n, err := io.ReadFull(src, extra[:]); n != 0 || err != io.EOF {
		return errors.New("source did not end at the verified length")
	}
	return nil
}
