// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && !ppc64

package process

import (
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNumFDsTracksOpenFiles(t *testing.T) {
	p, err := NewProcess(int32(os.Getpid()))
	require.NoError(t, err)

	// The first open file makes the Go runtime create its kqueue, so open
	// one before taking the baseline.
	warm, err := os.Open(os.DevNull)
	require.NoError(t, err)
	t.Cleanup(func() { warm.Close() })

	base, err := p.NumFDs()
	require.NoError(t, err)
	require.Positive(t, base)

	const extra = 5
	for i := 0; i < extra; i++ {
		f, err := os.Open(os.DevNull)
		require.NoError(t, err)
		t.Cleanup(func() { f.Close() })
	}
	got, err := p.NumFDs()
	require.NoError(t, err)
	assert.Equal(t, base+extra, got)
}

func TestEnvironOfChild(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "sleep", "30")
	cmd.Env = []string{"GOPSUTIL_TEST=environ", "PATH=/bin:/usr/bin"}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	p, err := NewProcess(int32(cmd.Process.Pid))
	require.NoError(t, err)
	got, err := p.Environ()
	require.NoError(t, err)
	assert.Equal(t, cmd.Env, got)
}
