// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package probe

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/boostsecurityio/bagel/internal/fileread"
	"github.com/boostsecurityio/bagel/pkg/config"
	"github.com/boostsecurityio/bagel/pkg/detector"
	"github.com/boostsecurityio/bagel/pkg/fileindex"
	"github.com/boostsecurityio/bagel/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// indexedProbes returns every built-in probe that reads the file index, and
// the names of all patterns in that index.
func indexedProbes(t *testing.T) (probes []Probe, patterns []string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("KUBECONFIG", "")
	// The git probe stops early when there is no global git config.
	require.NoError(t, os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\tname = example\n"), 0o600))

	cfg, err := config.Load("")
	require.NoError(t, err)
	for _, p := range cfg.FileIndex.Patterns {
		patterns = append(patterns, p.Name)
	}
	for _, p := range DefaultProbes(cfg, detector.NewDefaultRegistry()) {
		if _, ok := p.(FileIndexAware); ok {
			probes = append(probes, p)
		}
	}
	return probes, patterns
}

type executeOverInput struct {
	probe    Probe
	patterns []string
	path     string
}

func executeOver(t *testing.T, in executeOverInput) ([]models.Finding, error) {
	t.Helper()
	index := fileindex.NewFileIndex()
	for _, name := range in.patterns {
		index.Add(name, in.path)
	}
	in.probe.(FileIndexAware).SetFileIndex(index)

	type result struct {
		findings []models.Finding
		err      error
	}
	done := make(chan result, 1)
	go func() {
		findings, err := in.probe.Execute(t.Context())
		done <- result{findings, err}
	}()
	select {
	case r := <-done:
		return r.findings, r.err
	case <-time.After(20 * time.Second):
		require.FailNow(t, "probe did not return")
		return nil, nil
	}
}

func TestProbes_FileSwappedForAPipe(t *testing.T) {
	probes, patterns := indexedProbes(t)
	pipe := filepath.Join(t.TempDir(), "swapped")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))

	for _, p := range probes {
		t.Run(p.Name(), func(t *testing.T) {
			_, err := executeOver(t, executeOverInput{probe: p, patterns: patterns, path: pipe})
			require.ErrorIs(t, err, fileread.ErrNotRegular)
		})
	}
}

func TestProbes_HugeSparseFile(t *testing.T) {
	probes, patterns := indexedProbes(t)
	sparse := filepath.Join(t.TempDir(), "sparse")
	require.NoError(t, os.WriteFile(sparse, nil, 0o600))
	require.NoError(t, os.Truncate(sparse, 1<<40))

	// These skip a file over max_file_size by design.
	skips := []string{"ai_credentials", "ai_chats", "ai_mcp", "ai_context", "kube", "iac"}
	for _, p := range probes {
		t.Run(p.Name(), func(t *testing.T) {
			findings, err := executeOver(t, executeOverInput{probe: p, patterns: patterns, path: sparse})
			if slices.Contains(skips, p.Name()) {
				require.NoError(t, err)
				assert.Empty(t, findings)
				return
			}
			require.Error(t, err)
		})
	}
}

func TestProbes_Directory(t *testing.T) {
	probes, patterns := indexedProbes(t)
	for _, p := range probes {
		t.Run(p.Name(), func(t *testing.T) {
			_, err := executeOver(t, executeOverInput{probe: p, patterns: patterns, path: t.TempDir()})
			require.NoError(t, err)
		})
	}
}

func TestLineScans_StopAtTheSizeLimit(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "long")
	line := strings.Repeat(" ", 1023) + "\n"
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat(line, maxScanSize/1024+1)), 0o600))

	_, err := scanFileLines(t.Context(), path, "test", detector.NewDefaultRegistry(), 0)
	require.ErrorIs(t, err, fileread.ErrTooLarge)

	p := NewShellHistoryProbe(models.ProbeSettings{Enabled: true}, detector.NewDefaultRegistry())
	_, err = p.processHistoryFile(t.Context(), path)
	require.ErrorIs(t, err, fileread.ErrTooLarge)
}

func TestScanReaderLines_ReportsAReadThatFails(t *testing.T) {
	t.Parallel()
	r := io.MultiReader(strings.NewReader("one line\n"), iotest.ErrReader(syscall.EIO))
	_, err := scanReaderLines(t.Context(), "file:x", r, "test", detector.NewDefaultRegistry(), 0)
	require.ErrorIs(t, err, syscall.EIO)
}
