// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package scrubber

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/boostsecurityio/bagel/internal/fileread"
	"github.com/boostsecurityio/bagel/pkg/detector"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScrubFile_RefusesAPipeAndAHugeFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	huge := filepath.Join(dir, "huge")
	require.NoError(t, os.WriteFile(huge, []byte("password=secret\n"), 0o600))
	require.NoError(t, os.Truncate(huge, 1<<40))

	registry := detector.NewDefaultRegistry()
	_, _, err := scrubFile(pipe, registry)
	require.ErrorIs(t, err, fileread.ErrNotRegular)

	_, _, err = scrubFile(huge, registry)
	require.ErrorIs(t, err, fileread.ErrTooLarge)
	preview, err := Preview(t.Context(), PreviewInput{Files: []string{pipe, huge}, Registry: registry})
	require.NoError(t, err)
	assert.Equal(t, []string{pipe, huge}, preview.Unread)

	info, err := os.Stat(huge)
	require.NoError(t, err)
	assert.Equal(t, int64(1<<40), info.Size(), "a file that was not read whole is left alone")
}
