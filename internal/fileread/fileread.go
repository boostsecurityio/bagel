// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

// Package fileread reads files a scan found earlier. Their owner may have
// replaced them since, so it never waits on an open and never reads without a
// limit.
package fileread

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// ErrNotRegular reports a path that leads to a named pipe, a socket or a device.
var ErrNotRegular = errors.New("not a regular file")

// ErrDirectory reports a path that leads to a directory.
var ErrDirectory = errors.New("is a directory")

// ErrTooLarge reports a file with more content than the read limit.
var ErrTooLarge = errors.New("file larger than the read limit")

// Open opens path for reading, following links, and refuses with ErrNotRegular
// what the open handle shows to be a named pipe, a socket or a device other than
// the null device, and with ErrDirectory a directory.
func Open(path string) (*os.File, error) {
	file, err := openNonblocking(path)
	if err != nil {
		// A socket fails to open, with an error that differs per OS.
		if info, statErr := os.Stat(path); statErr == nil {
			if typeErr := checkType(path, info); typeErr != nil {
				return nil, typeErr
			}
		}
		return nil, fmt.Errorf("open file: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("stat open file: %w", err)
	}
	if err := checkType(path, info); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func openNonblocking(path string) (*os.File, error) {
	for tries := 0; ; tries++ {
		// Without O_NONBLOCK, opening a named pipe waits for a writer.
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		// On Linux a file that another process holds a write lease on fails to
		// open at first, and that process is told to give the lease up.
		if !errors.Is(err, syscall.EAGAIN) || tries == 10 {
			return file, err //nolint:wrapcheck // Open wraps it
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func checkType(path string, info fs.FileInfo) error {
	mode := info.Mode()
	switch {
	case mode.IsDir():
		return fmt.Errorf("open %s: %w", path, ErrDirectory)
	// Windows cloud placeholders are irregular but readable. Dotfiles are often
	// linked to the null device to turn them off.
	case mode.Type()&^fs.ModeIrregular == 0, isNullDevice(path, info):
		return nil
	}
	return fmt.Errorf("open %s: %w", path, ErrNotRegular)
}

func isNullDevice(path string, info fs.FileInfo) bool {
	null, err := os.Stat(os.DevNull)
	if err != nil || info.Mode()&fs.ModeCharDevice == 0 || !os.SameFile(info, null) {
		return false
	}
	// os.SameFile cannot tell one Windows device from another.
	return runtime.GOOS != "windows" || strings.EqualFold(filepath.Base(path), os.DevNull)
}

// Read returns the content of path, or ErrTooLarge when it is over limit bytes.
func Read(path string, limit int64) ([]byte, error) {
	file, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat open file: %w", err)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("read %s: %w", path, ErrTooLarge)
	}
	content, err := io.ReadAll(Limit(file, limit))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return content, nil
}

// Limit returns a reader of r that fails with ErrTooLarge once it has returned
// limit bytes and r has more.
func Limit(r io.Reader, limit int64) io.Reader {
	return &limitedReader{r: r, left: limit}
}

type limitedReader struct {
	r    io.Reader
	left int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if int64(len(p))-1 > l.left {
		p = p[:l.left+1]
	}
	n, err := l.r.Read(p)
	if int64(n) > l.left {
		n = int(l.left)
		l.left = 0
		return n, ErrTooLarge
	}
	l.left -= int64(n)
	return n, err //nolint:wrapcheck // io.EOF must reach the caller unwrapped
}
