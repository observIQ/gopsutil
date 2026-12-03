// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package process

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func selfProcess(t *testing.T) *Process {
	t.Helper()
	p, err := NewProcess(int32(os.Getpid()))
	require.NoError(t, err)
	return p
}

func TestNetBSDPidsHasSelf(t *testing.T) {
	pids, err := Pids()
	require.NoError(t, err)
	assert.Contains(t, pids, int32(os.Getpid()))
	assert.Contains(t, pids, int32(1))
}

func TestNetBSDSelfIdentity(t *testing.T) {
	p := selfProcess(t)

	ppid, err := p.Ppid()
	require.NoError(t, err)
	assert.Equal(t, int32(os.Getppid()), ppid)

	name, err := p.Name()
	require.NoError(t, err)
	assert.Equal(t, filepath.Base(os.Args[0]), name)

	uids, err := p.Uids()
	require.NoError(t, err)
	assert.Equal(t, []uint32{uint32(os.Getuid()), uint32(os.Geteuid()), uint32(os.Geteuid())}, uids)

	gids, err := p.Gids()
	require.NoError(t, err)
	assert.Equal(t, []uint32{uint32(os.Getgid()), uint32(os.Getegid()), uint32(os.Getegid())}, gids)

	groups, err := p.Groups()
	require.NoError(t, err)
	want, err := os.Getgroups()
	require.NoError(t, err)
	for _, g := range want {
		assert.Contains(t, groups, uint32(g))
	}
}

func TestNetBSDSelfPaths(t *testing.T) {
	p := selfProcess(t)

	exe, err := p.Exe()
	require.NoError(t, err)
	wantExe, err := os.Executable()
	require.NoError(t, err)
	assert.Equal(t, wantExe, exe)

	cwd, err := p.Cwd()
	require.NoError(t, err)
	wantCwd, err := os.Getwd()
	require.NoError(t, err)
	assert.Equal(t, wantCwd, cwd)

	argv, err := p.CmdlineSlice()
	require.NoError(t, err)
	assert.Equal(t, os.Args, argv)
}

func TestNetBSDEnvironOfChild(t *testing.T) {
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

	require.Eventually(t, func() bool {
		status, err := p.Status()
		return err == nil && slices.Equal(status, []string{Sleep})
	}, 5*time.Second, 50*time.Millisecond)
}

func TestNetBSDStoppedChild(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "sleep", "30")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	require.NoError(t, cmd.Process.Signal(syscall.SIGSTOP))

	p, err := NewProcess(int32(cmd.Process.Pid))
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		status, err := p.Status()
		return err == nil && slices.Equal(status, []string{Stop})
	}, 5*time.Second, 50*time.Millisecond)
}

func TestNetBSDSelfResources(t *testing.T) {
	p := selfProcess(t)

	threads, err := p.NumThreads()
	require.NoError(t, err)
	assert.Greater(t, threads, int32(1), "a Go program runs more than one LWP")

	created, err := p.CreateTime()
	require.NoError(t, err)
	assert.InDelta(t, time.Now().UnixMilli(), created, float64(10*time.Minute/time.Millisecond))

	mem, err := p.MemoryInfo()
	require.NoError(t, err)
	assert.Positive(t, mem.RSS)
	assert.Greater(t, mem.VMS, mem.RSS)

	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) { // burn CPU so user time is not 0
	}
	times, err := p.Times()
	require.NoError(t, err)
	assert.Positive(t, times.User)

	nice, err := p.Nice()
	require.NoError(t, err)
	wantNice, err := syscall.Getpriority(syscall.PRIO_PROCESS, 0)
	require.NoError(t, err)
	assert.Equal(t, int32(wantNice), nice)

	sw, err := p.NumCtxSwitches()
	require.NoError(t, err)
	assert.Positive(t, sw.Voluntary+sw.Involuntary)

	faults, err := p.PageFaults()
	require.NoError(t, err)
	assert.Positive(t, faults.MinorFaults)
}

func TestNetBSDNumFDsTracksOpenFiles(t *testing.T) {
	p := selfProcess(t)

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
