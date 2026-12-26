// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/boostsecurityio/bagel/pkg/detector"
	"github.com/boostsecurityio/bagel/pkg/fileindex"
	"github.com/boostsecurityio/bagel/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPAT = "ghp_1234567890123456789012345678901234567890"

func writeSmallFiles(t testing.TB, n int) []string {
	t.Helper()
	dir := t.TempDir()
	paths := make([]string, n)
	for i := range paths {
		paths[i] = filepath.Join(dir, fmt.Sprintf("config-%d", i))
		content := fmt.Sprintf("[core]\n\teditor = vim\n\tname = file%d\n", i)
		require.NoError(t, os.WriteFile(paths[i], []byte(content), 0o600))
	}
	return paths
}

func TestScanFileLines_SmallFilesDoNotEachAllocateALineBuffer(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts are skewed under -race")
	}
	const n = 200
	paths := writeSmallFiles(t, n)
	registry := detector.NewDefaultRegistry()
	ctx := context.Background()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for _, p := range paths {
		_, err := scanFileLines(ctx, p, "test", registry, 0)
		require.NoError(t, err)
	}
	runtime.ReadMemStats(&after)

	perFile := (after.TotalAlloc - before.TotalAlloc) / n
	assert.Less(t, perFile, uint64(16*1024), "bytes allocated per small file")
}

func TestScanReaderLines_MaxLineSize(t *testing.T) {
	t.Parallel()

	const maxLineSize = 128 * 1024
	pad := func(n int) string { return strings.Repeat("x", n-len(testPAT)-1) + " " + testPAT }

	tests := []struct {
		name      string
		content   string
		wantLines []int
		wantErr   error
	}{
		{
			name:      "line just under the limit is read whole",
			content:   "first\n" + pad(maxLineSize-1) + "\n" + testPAT + "\n",
			wantLines: []int{2, 3},
		},
		{
			name:      "line over the limit stops the scan",
			content:   testPAT + "\n" + pad(maxLineSize+1) + "\n" + testPAT + "\n",
			wantLines: []int{1},
			wantErr:   bufio.ErrTooLong,
		},
	}

	registry := detector.NewDefaultRegistry()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			findings, err := scanReaderLines(context.Background(), "test", strings.NewReader(tt.content), "test", registry, maxLineSize)
			require.ErrorIs(t, err, tt.wantErr)

			lines := make([]int, len(findings))
			for i, f := range findings {
				lines[i] = f.Metadata["line_number"].(int)
			}
			assert.Equal(t, tt.wantLines, lines)
		})
	}
}

func TestScanFileLines_ConcurrentScansKeepTheirOwnLines(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	registry := detector.NewDefaultRegistry()
	const n = 32
	paths := make([]string, n)
	for i := range paths {
		paths[i] = filepath.Join(dir, fmt.Sprintf("f%d", i))
		content := strings.Repeat("filler line\n", i) + testPAT + "\n"
		require.NoError(t, os.WriteFile(paths[i], []byte(content), 0o600))
	}

	var wg sync.WaitGroup
	for range 4 {
		for i, p := range paths {
			wg.Go(func() {
				findings, err := scanFileLines(context.Background(), p, "test", registry, 0)
				if err != nil {
					t.Error(err)
					return
				}
				if assert.Len(t, findings, 1) {
					assert.Equal(t, "file:"+p, findings[0].Path)
					assert.Equal(t, i+1, findings[0].Metadata["line_number"])
				}
			})
		}
	}
	wg.Wait()
}

func BenchmarkScanFileLines_SmallFiles(b *testing.B) {
	paths := writeSmallFiles(b, 200)
	registry := detector.NewDefaultRegistry()
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		for _, p := range paths {
			_, err := scanFileLines(ctx, p, "test", registry, 0)
			require.NoError(b, err)
		}
	}
}

func TestProbes_OutOfTimeIsAnError(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "a.json")
	require.NoError(t, os.WriteFile(path, []byte("{}\n"), 0o600))
	index := fileindex.NewFileIndex()
	index.Add("claude_chats", path)
	index.Add("codex_credentials", path)
	chats := NewAIChatsProbe(models.ProbeSettings{Enabled: true}, detector.NewRegistry())
	chats.SetFileIndex(index)
	credentials := NewAICredentialsProbe(models.ProbeSettings{Enabled: true}, detector.NewRegistry())
	credentials.SetFileIndex(index)

	for _, p := range []Probe{
		chats,
		credentials,
		NewGitProbe(models.ProbeSettings{Enabled: true}, detector.NewRegistry()),
	} {
		t.Run(p.Name(), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 0)
			defer cancel()
			_, err := p.Execute(ctx)
			require.ErrorIs(t, err, context.DeadlineExceeded)
		})
	}
}
