// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package process

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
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
	want := []string{"GOPSUTIL_TEST=environ", "PATH=/bin:/usr/bin"}
	// kern.proc.env fails with ENOMEM for a few percent of processes on
	// FreeBSD 15.1 (fixed in 15.2), for as long as the process lives. The kernel
	// reads the strings in 256-byte chunks and drops a chunk that runs past
	// the end of the stack. The stack address is random, so use a new child.
	var got []string
	var err error
	for range 10 {
		got, err = environOfNewChild(t, want)
		if !errors.Is(err, unix.ENOMEM) {
			break
		}
	}
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func environOfNewChild(t *testing.T, env []string) ([]string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "sleep", "30")
	cmd.Env = env
	require.NoError(t, cmd.Start())
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	p, err := NewProcess(int32(cmd.Process.Pid))
	require.NoError(t, err)
	return p.Environ()
}
