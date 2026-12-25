// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package process

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// psMemoryBytes returns the virtual and resident size of pid that ps reports, in bytes.
func psMemoryBytes(t *testing.T, pid int) (vsz, rss uint64) {
	t.Helper()
	//nolint:gosec // the pid of a child of this test
	out, err := exec.CommandContext(t.Context(), "ps", "-o", "vsz=,rss=", "-p", strconv.Itoa(pid)).Output()
	require.NoError(t, err)
	fields := strings.Fields(string(out))
	require.Len(t, fields, 2, "ps output %q", out)
	vsz, err = strconv.ParseUint(fields[0], 10, 64)
	require.NoError(t, err)
	rss, err = strconv.ParseUint(fields[1], 10, 64)
	require.NoError(t, err)
	return vsz * 1024, rss * 1024
}

func TestMemoryInfoMatchesPS(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "sleep", "60")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	p, err := NewProcess(int32(cmd.Process.Pid))
	require.NoError(t, err)

	// The child's memory still changes while it starts, so compare until two readings line up.
	var vsz, rss uint64
	var got *MemoryInfoStat
	assert.Eventually(t, func() bool {
		vsz, rss = psMemoryBytes(t, cmd.Process.Pid)
		got, err = p.MemoryInfo()
		return err == nil && got.VMS == vsz && got.RSS == rss
	}, 5*time.Second, 50*time.Millisecond)
	require.NoError(t, err)
	assert.Equal(t, vsz, got.VMS, "virtual size in bytes")
	assert.Equal(t, rss, got.RSS, "resident size in bytes")
	assert.Positive(t, got.VMS)
}
