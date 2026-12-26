// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/boostsecurityio/bagel/pkg/models"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUniqueFilePaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		findings []models.Finding
		want     []string
	}{
		{
			name:     "empty findings",
			findings: nil,
			want:     []string{},
		},
		{
			name: "single file",
			findings: []models.Finding{
				{Path: "file:/home/user/.bash_history"},
			},
			want: []string{"/home/user/.bash_history"},
		},
		{
			name: "deduplicates same file",
			findings: []models.Finding{
				{Path: "file:/home/user/.bash_history"},
				{Path: "file:/home/user/.bash_history"},
			},
			want: []string{"/home/user/.bash_history"},
		},
		{
			name: "multiple distinct files",
			findings: []models.Finding{
				{Path: "file:/home/user/.bash_history"},
				{Path: "file:/home/user/.zsh_history"},
			},
			want: []string{
				"/home/user/.bash_history",
				"/home/user/.zsh_history",
			},
		},
		{
			name: "path without file prefix",
			findings: []models.Finding{
				{Path: "/home/user/.bash_history"},
			},
			want: []string{"/home/user/.bash_history"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := uniqueFilePaths(tt.findings)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFilterByGracePeriod(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	// Create an old file (2 hours ago)
	oldFile := filepath.Join(dir, "old.jsonl")
	require.NoError(t, os.WriteFile(oldFile, []byte("data"), 0600))
	oldTime := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(oldFile, oldTime, oldTime))

	// Create a recent file (just now)
	newFile := filepath.Join(dir, "new.jsonl")
	require.NoError(t, os.WriteFile(newFile, []byte("data"), 0600))

	t.Run("filters recent files", func(t *testing.T) {
		t.Parallel()
		result := filterByGracePeriod([]string{oldFile, newFile}, 60)
		assert.Contains(t, result, oldFile)
		assert.NotContains(t, result, newFile)
	})

	t.Run("grace zero includes all", func(t *testing.T) {
		t.Parallel()
		result := filterByGracePeriod([]string{oldFile, newFile}, 0)
		assert.Contains(t, result, oldFile)
		assert.Contains(t, result, newFile)
	})

	t.Run("empty input", func(t *testing.T) {
		t.Parallel()
		result := filterByGracePeriod(nil, 60)
		assert.Empty(t, result)
	})

	t.Run("nonexistent file skipped", func(t *testing.T) {
		t.Parallel()
		result := filterByGracePeriod([]string{"/nonexistent/path"}, 60)
		assert.Empty(t, result)
	})
}

// runScrubOutput is what the command prints with --dry-run and file as --file.
func runScrubOutput(t *testing.T, file string) (string, error) {
	t.Helper()
	wasFile, wasDryRun, wasStdout := scrubFile, scrubDryRun, os.Stdout
	t.Cleanup(func() { scrubFile, scrubDryRun, os.Stdout = wasFile, wasDryRun, wasStdout })
	out, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	require.NoError(t, err)
	defer out.Close()
	scrubFile, scrubDryRun, os.Stdout = file, true, out

	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	runErr := runScrub(cmd, nil)

	_, err = out.Seek(0, io.SeekStart)
	require.NoError(t, err)
	printed, err := io.ReadAll(out)
	require.NoError(t, err)
	return string(printed), runErr
}

func TestRunScrub_SaysWhatItCouldNotCheck(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	history := filepath.Join(home, ".zsh_history")
	require.NoError(t, os.WriteFile(history, []byte("ls\n"), 0o600))

	out, err := runScrubOutput(t, "")
	require.NoError(t, err)
	assert.Contains(t, out, "Nothing to scrub.\n")

	require.NoError(t, os.Truncate(history, 64*1024*1024+1))
	out, err = runScrubOutput(t, "")
	require.NoError(t, err)
	assert.Contains(t, out, "Not everything was checked, see the warnings of: shell_history")
	assert.NotContains(t, out, "Nothing to scrub.\n")

	out, err = runScrubOutput(t, history)
	require.Error(t, err)
	assert.Contains(t, out, history)
	assert.NotContains(t, out, "Nothing to scrub")
}
