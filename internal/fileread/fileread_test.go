// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

package fileread

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRead(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		size    int
		limit   int64
		wantErr error
	}{
		{name: "empty", size: 0, limit: 10},
		{name: "at the limit", size: 10, limit: 10},
		{name: "over the limit", size: 11, limit: 10, wantErr: ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "file")
			want := strings.Repeat("x", tt.size)
			require.NoError(t, os.WriteFile(path, []byte(want), 0o600))

			content, err := Read(path, tt.limit)
			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr == nil {
				assert.NotNil(t, content)
				assert.Equal(t, want, string(content))
			}
		})
	}
}

func TestRead_Missing(t *testing.T) {
	t.Parallel()
	_, err := Read(filepath.Join(t.TempDir(), "missing"), 10)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestOpen_RefusesADirectory(t *testing.T) {
	t.Parallel()
	_, err := Open(t.TempDir())
	require.ErrorIs(t, err, ErrDirectory)
}

func TestRead_NullDevice(t *testing.T) {
	t.Parallel()
	content, err := Read(os.DevNull, 10)
	require.NoError(t, err)
	assert.Empty(t, content)
}

func TestLimit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		want    string
		wantErr error
	}{
		{name: "under", content: "abc", want: "abc"},
		{name: "exact", content: "abcd", want: "abcd"},
		{name: "over", content: "abcde", want: "abcd", wantErr: ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for name, r := range map[string]io.Reader{
				"whole":  strings.NewReader(tt.content),
				"1 byte": iotest.OneByteReader(strings.NewReader(tt.content)),
			} {
				got, err := io.ReadAll(Limit(r, 4))
				require.ErrorIs(t, err, tt.wantErr, name)
				assert.Equal(t, tt.want, string(got), name)
			}
		})
	}
}
