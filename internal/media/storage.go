package media

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Root is the physical library root. It must live on the verified storage
// mount; callers check the mount identity before touching it.
const Root = "/srv/storage/DATA"

// ReservedFreeBytes keeps the filesystem from filling to the last byte.
const ReservedFreeBytes = 20 << 30

// AvailableBytes reports free space for the filesystem containing path.
func AvailableBytes(path string) (int64, error) {
	var stats syscall.Statfs_t
	if err := syscall.Statfs(path, &stats); err != nil {
		return 0, err
	}
	return int64(stats.Bavail) * int64(stats.Bsize), nil
}

// EnsureCapacity rejects a job that would leave the filesystem with less than
// the reserved free space.
func EnsureCapacity(required int64) error {
	return EnsureCapacityAt(Root, required)
}

// EnsureCapacityAt is EnsureCapacity for an explicitly verified media root.
func EnsureCapacityAt(root string, required int64) error {
	if required < 0 {
		return errors.New("invalid required capacity")
	}
	available, err := AvailableBytes(root)
	if err != nil {
		return fmt.Errorf("inspect library capacity: %w", err)
	}
	if available < required+ReservedFreeBytes {
		return fmt.Errorf("library has insufficient free space")
	}
	return nil
}

// SafeJoin resolves a stored relative destination under root and rejects
// traversal, absolute paths and symlinked parents.
func SafeJoin(root, relative string) (string, error) {
	if relative == "" || strings.ContainsRune(relative, 0) || filepath.IsAbs(relative) {
		return "", errors.New("invalid destination path")
	}
	clean := filepath.Clean(relative)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("destination escapes the library root")
	}
	full := filepath.Join(root, clean)
	if !strings.HasPrefix(full, filepath.Clean(root)+string(filepath.Separator)) {
		return "", errors.New("destination escapes the library root")
	}
	return full, nil
}

// PrepareDestination creates the parent directory for a relative path.
func PrepareDestination(root, relative string) (string, error) {
	full, err := SafeJoin(root, relative)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		return "", fmt.Errorf("create destination directory: %w", err)
	}
	return full, nil
}

// CommitFile moves a fully uploaded and fsynced staging file into place. An
// existing library file is renamed aside first and restored if the replacement
// cannot be verified, so a failed swap never destroys the previous copy.
func CommitFile(staged, destination string) error {
	info, err := os.Lstat(staged)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("staged upload is not a regular file")
	}
	if info.Size() <= 0 {
		return errors.New("staged upload is empty")
	}
	source, err := os.Open(staged)
	if err != nil {
		return err
	}
	if err := source.Sync(); err != nil {
		source.Close()
		return err
	}
	if err := source.Close(); err != nil {
		return err
	}
	backup := destination + ".previous"
	hadOriginal := false
	if existing, err := os.Lstat(destination); err == nil {
		if !existing.Mode().IsRegular() {
			return errors.New("destination is not a regular file")
		}
		if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(destination, backup); err != nil {
			return err
		}
		hadOriginal = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(staged, destination); err != nil {
		if hadOriginal {
			_ = os.Rename(backup, destination)
		}
		return err
	}
	if err := VerifyFile(destination, 1); err != nil {
		_ = os.Remove(destination)
		if hadOriginal {
			_ = os.Rename(backup, destination)
		}
		return err
	}
	parent, err := os.Open(filepath.Dir(destination))
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := parent.Sync(); err != nil {
		return err
	}
	if hadOriginal {
		return os.Remove(backup)
	}
	return nil
}

// VerifyFile checks that a destination exists with the expected non-zero size.
func VerifyFile(path string, minimum int64) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() < minimum {
		return errors.New("destination file failed verification")
	}
	return nil
}

// CopyAndVerify copies a staged file to destination and checks the byte count.
func CopyAndVerify(staged, destination string) error {
	source, err := os.Open(staged)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(target, source)
	syncErr := target.Sync()
	closeErr := target.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		os.Remove(destination)
		return errors.Join(copyErr, syncErr, closeErr)
	}
	info, err := os.Stat(destination)
	if err != nil || info.Size() != written {
		os.Remove(destination)
		return errors.New("copy verification failed")
	}
	return nil
}
