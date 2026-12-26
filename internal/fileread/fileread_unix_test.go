// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package fileread

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpen_RefusesWhatIsNotAFile(t *testing.T) {
	t.Parallel()

	// A socket path is limited to about 100 bytes, less than t.TempDir can need.
	dir, err := os.MkdirTemp("/tmp", "bagel")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	pipe := filepath.Join(dir, "pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(pipe, link))
	socket := filepath.Join(dir, "socket")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	for _, path := range []string{pipe, link, socket, "/dev/zero"} {
		_, err := Open(path)
		require.ErrorIs(t, err, ErrNotRegular, path)
	}
}

func TestRead_NullDeviceIsEmpty(t *testing.T) {
	t.Parallel()
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(os.DevNull, link))

	content, err := Read(link, 100)
	require.NoError(t, err)
	assert.Empty(t, content)
}

func TestOpen_FollowsALinkToAFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, []byte("content"), 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(file, link))

	content, err := Read(link, 100)
	require.NoError(t, err)
	assert.Equal(t, "content", string(content))
}
