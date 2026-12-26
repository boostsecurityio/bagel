// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/boostsecurityio/bagel/internal/fileread"
	"github.com/boostsecurityio/bagel/pkg/detector"
	"github.com/boostsecurityio/bagel/pkg/fileindex"
	"github.com/boostsecurityio/bagel/pkg/models"
	"github.com/rs/zerolog/log"
)

// Probe defines the interface that all probes must implement
type Probe interface {
	// Name returns the name of the probe (e.g., "git", "ssh", "npm")
	Name() string

	// Execute runs the probe and returns findings
	Execute(ctx context.Context) ([]models.Finding, error)

	// IsEnabled returns whether the probe is enabled
	IsEnabled() bool
}

// FileIndexAware is an optional interface that probes can implement
// to receive the pre-built file index before execution
type FileIndexAware interface {
	// SetFileIndex provides the file index to the probe
	SetFileIndex(index *fileindex.FileIndex)
}

// FingerprintSaltAware is an optional interface that probes can implement
// to receive the machine-specific fingerprint salt before execution
type FingerprintSaltAware interface {
	// SetFingerprintSalt provides the fingerprint salt to the probe
	SetFingerprintSalt(salt string)
}

// Result represents the output of a probe execution
type Result struct {
	ProbeName string
	Findings  []models.Finding
	Error     error
}

// defaultMaxLineSize is the safe per-line cap used when the caller passes 0.
// bufio's own default is 64KB, which silently truncates the rest of a file
// the moment it hits a longer line — matching shell_history's 1MB lets us
// handle minified JSON values, long base64 tokens, and the like.
const defaultMaxLineSize = 1024 * 1024

var lineBufPool = sync.Pool{New: func() any {
	b := make([]byte, 64*1024)
	return &b
}}

// newLineScanner returns a scanner over r backed by a pooled 64 KiB buffer
// that grows on demand up to maxLineSize. Call release once scanning is done.
// Tokens must be copied out (scanner.Text) before release, since the buffer
// is handed to the next scan.
func newLineScanner(r io.Reader, maxLineSize int) (*bufio.Scanner, func()) {
	buf, _ := lineBufPool.Get().(*[]byte)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(*buf, maxLineSize)
	return scanner, func() { lineBufPool.Put(buf) }
}

// maxConfigSize caps a config file that a probe holds whole in memory.
const maxConfigSize = 4 * 1024 * 1024

// maxScanSize caps a file that a probe scans line by line.
const maxScanSize = 64 * 1024 * 1024

// readFile returns the content of path. It returns nil without an error for a
// file that is gone or not permitted and for a directory (logged at debug), and
// an error for any other file it did not read whole, so that the probe reports
// it did not finish.
func readFile(ctx context.Context, path string, limit int64) ([]byte, error) {
	content, err := fileread.Read(path, limit)
	if err != nil {
		return nil, readFailure(ctx, path, err)
	}
	return content, nil
}

// readSmallFile is readFile for probes that skip files over max_file_size by
// design: such a file is logged at debug and is not an error.
func readSmallFile(ctx context.Context, path string, maxFileSize int64) ([]byte, error) {
	content, err := readFile(ctx, path, maxFileSize)
	if errors.Is(err, fileread.ErrTooLarge) {
		log.Ctx(ctx).Debug().
			Str("file", path).
			Int64("max_size_bytes", maxFileSize).
			Msg("Skipping oversized file")
		return nil, nil
	}
	return content, err
}

// readFailure logs err at debug and returns nil if the file is gone, not
// permitted or a directory. It returns any other err.
func readFailure(ctx context.Context, path string, err error) error {
	quiet := []error{fs.ErrNotExist, fs.ErrPermission, syscall.ENOTDIR, fileread.ErrDirectory}
	if !slices.ContainsFunc(quiet, func(q error) bool { return errors.Is(err, q) }) {
		return err
	}
	log.Ctx(ctx).Debug().
		Err(err).
		Str("file", path).
		Msg("Cannot read file")
	return nil
}

// scanFileLines opens filePath and runs registry.DetectAll against each
// non-empty line, attaching the 1-based line number to every finding so the
// reporter can render a "path:line" location. Returns nil if the file can't
// be opened (logged at debug). The error is set when the file was refused or
// only partly scanned; the findings up to that point come with it. Use this
// for line-oriented formats — INI, dotenv, JSONL, URL-per-line credential
// stores. SSH keys and other multi-line PEM blocks must keep their whole-file
// scan path.
//
// maxLineSize sets the per-line buffer cap; 0 means defaultMaxLineSize.
func scanFileLines(
	ctx context.Context,
	filePath string,
	probeName string,
	registry *detector.Registry,
	maxLineSize int,
) ([]models.Finding, error) {
	file, err := fileread.Open(filePath)
	if err != nil {
		return nil, readFailure(ctx, filePath, err)
	}
	defer file.Close()

	return scanReaderLines(ctx, "file:"+filePath, fileread.Limit(file, maxScanSize), probeName, registry, maxLineSize)
}

// scanReaderLines is the line-scanning core. Callers that already hold the
// file content in memory (e.g. probes that also need it for misconfig
// parsing) can pass bytes.NewReader(content) here to avoid re-reading the
// file from disk. source identifies the origin and is set verbatim on each
// finding's DetectionContext.Source (typically "file:<path>"). The error is set
// when part of the source was not scanned.
func scanReaderLines(
	ctx context.Context,
	source string,
	r io.Reader,
	probeName string,
	registry *detector.Registry,
	maxLineSize int,
) ([]models.Finding, error) {
	if maxLineSize <= 0 {
		maxLineSize = defaultMaxLineSize
	}
	scanner, release := newLineScanner(r, maxLineSize)
	defer release()

	var findings []models.Finding
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		detCtx := models.NewDetectionContext(models.NewDetectionContextInput{
			Source:    source,
			ProbeName: probeName,
		}).WithLineNumber(lineNum)
		findings = append(findings, registry.DetectAll(line, detCtx)...)
	}
	if err := scanner.Err(); err != nil {
		return findings, readFailure(ctx, source, fmt.Errorf("scan %s after line %d: %w", source, lineNum, err))
	}
	return findings, nil
}
