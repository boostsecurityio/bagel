// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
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

func TestSplitByGracePeriod(t *testing.T) {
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

	t.Run("separates recent files", func(t *testing.T) {
		t.Parallel()
		older, tooRecent := splitByGracePeriod([]string{oldFile, newFile}, 60)
		assert.Equal(t, []string{oldFile}, older)
		assert.Equal(t, []string{newFile}, tooRecent)
	})

	t.Run("grace zero includes all", func(t *testing.T) {
		t.Parallel()
		older, tooRecent := splitByGracePeriod([]string{oldFile, newFile}, 0)
		assert.Equal(t, []string{oldFile, newFile}, older)
		assert.Empty(t, tooRecent)
	})

	t.Run("empty input", func(t *testing.T) {
		t.Parallel()
		older, tooRecent := splitByGracePeriod(nil, 60)
		assert.Empty(t, older)
		assert.Empty(t, tooRecent)
	})

	t.Run("nonexistent file skipped", func(t *testing.T) {
		t.Parallel()
		older, tooRecent := splitByGracePeriod([]string{"/nonexistent/path"}, 60)
		assert.Empty(t, older)
		assert.Empty(t, tooRecent)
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

// scrubHome is an empty directory that the command takes for the home directory.
func scrubHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	return home
}

const tokenLine = "export GITHUB_TOKEN=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"

// writeOldFile writes a file that was changed before the grace period.
func writeOldFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	old := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(path, old, old))
}

func TestRunScrub_SaysWhatItCouldNotCheck(t *testing.T) {
	home := scrubHome(t)
	history := filepath.Join(home, ".zsh_history")
	require.NoError(t, os.WriteFile(history, []byte("ls\n"), 0o600))

	out, err := runScrubOutput(t, "")
	require.NoError(t, err)
	assert.Contains(t, out, "Nothing to scrub.\n")

	require.NoError(t, os.Truncate(history, 64*1024*1024+1))
	out, err = runScrubOutput(t, "")
	require.NoError(t, err)
	assert.Contains(t, out, "Not everything was checked, see the warnings of: shell_history")
	assert.Contains(t, out, "Nothing to scrub in what was checked.\n")
	assert.NotContains(t, out, "Nothing to scrub.\n")

	out, err = runScrubOutput(t, history)
	require.Error(t, err)
	assert.Contains(t, out, history)
	assert.NotContains(t, out, "Nothing to scrub")
}

func TestRunScrub_SaysWhatItCouldNotCheckNextToRedactions(t *testing.T) {
	history := filepath.Join(scrubHome(t), ".zsh_history")
	writeOldFile(t, history, tokenLine+strings.Repeat("x", 1024*1024+1)+"\n")

	out, err := runScrubOutput(t, "")
	require.NoError(t, err)
	assert.Contains(t, out, "Total redactions:    1\n")
	assert.Contains(t, out, "Not everything was checked, see the warnings of: shell_history")
}

func TestRunScrub_NamesFilesChangedTooRecently(t *testing.T) {
	const tooRecent = "changed too recently"

	t.Run("nothing else found", func(t *testing.T) {
		history := filepath.Join(scrubHome(t), ".zsh_history")
		require.NoError(t, os.WriteFile(history, []byte(tokenLine), 0o600))

		out, err := runScrubOutput(t, "")
		require.NoError(t, err)
		assert.Contains(t, out, tooRecent)
		assert.Contains(t, out, history)
		assert.NotContains(t, out, "Nothing to scrub")
	})

	t.Run("not everything was checked", func(t *testing.T) {
		history := filepath.Join(scrubHome(t), ".zsh_history")
		content := tokenLine + strings.Repeat("x", 1024*1024+1) + "\n"
		require.NoError(t, os.WriteFile(history, []byte(content), 0o600))

		out, err := runScrubOutput(t, "")
		require.NoError(t, err)
		assert.Contains(t, out, tooRecent)
		assert.Contains(t, out, history)
		assert.NotContains(t, out, "Nothing to scrub")
	})

	t.Run("an older file has redactions", func(t *testing.T) {
		home := scrubHome(t)
		history := filepath.Join(home, ".zsh_history")
		require.NoError(t, os.WriteFile(history, []byte(tokenLine), 0o600))
		older := filepath.Join(home, ".bash_history")
		writeOldFile(t, older, tokenLine)

		out, err := runScrubOutput(t, "")
		require.NoError(t, err)
		assert.Contains(t, out, "Total redactions:    1\n")
		assert.Contains(t, out, older)
		assert.Contains(t, out, tooRecent)
		assert.Contains(t, out, history)
	})
}

func TestRunScrub_SaysThatSomeSecretsCannotBeRedacted(t *testing.T) {
	history := filepath.Join(scrubHome(t), ".zsh_history")
	require.NoError(t, os.WriteFile(history, []byte("export SERVICE_SECRET=q7Zr2Lx9Vb4Nt6Kw8Yc3\n"), 0o600))

	out, err := runScrubOutput(t, "")
	require.NoError(t, err)
	assert.Contains(t, out, history)
	assert.Contains(t, out, "not every kind of secret can be redacted")
	assert.NotContains(t, out, "because")
}

func TestRunScrub_UnreadFileFailsOnlyWithFile(t *testing.T) {
	// Blank lines, so that the detectors have nothing to do.
	oversized := tokenLine + strings.Repeat(strings.Repeat(" ", 1023)+"\n", 64*1024)

	tests := []struct {
		name   string
		path   string
		config string
	}{
		{
			name:   "with a probe error",
			path:   ".zsh_history",
			config: "version: 1\n",
		},
		{
			name:   "without a probe error",
			path:   filepath.Join(".claude", "projects", "example", "session.jsonl"),
			config: "version: 1\nprobes:\n  ai_chats:\n    enabled: true\n    flags:\n      max_file_size: 134217728\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := scrubHome(t)
			wasConfig := cfgFile
			t.Cleanup(func() { cfgFile = wasConfig })
			cfgFile = filepath.Join(home, "bagel.yaml")
			require.NoError(t, os.WriteFile(cfgFile, []byte(tt.config), 0o600))
			path := filepath.Join(home, tt.path)
			writeOldFile(t, path, oversized)

			out, err := runScrubOutput(t, "")
			require.NoError(t, err)
			assert.Contains(t, out, path)
			assert.Contains(t, out, "Nothing to scrub in what was checked.\n")

			_, err = runScrubOutput(t, path)
			require.Error(t, err)
		})
	}
}
