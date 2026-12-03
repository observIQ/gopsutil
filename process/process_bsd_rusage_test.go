// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || dragonfly || (openbsd && !ppc64)

package process

import (
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func selfRusage(t *testing.T) unix.Rusage {
	t.Helper()
	var ru unix.Rusage
	require.NoError(t, unix.Getrusage(unix.RUSAGE_SELF, &ru))
	return ru
}

// processWideRusage reports whether kinfo_proc carries rusage for the whole
// process. FreeBSD and DragonFly do. OpenBSD carries the main thread's counters, as ps
// shows them, so they can be lower than getrusage's process total.
var processWideRusage = runtime.GOOS == "freebsd" || runtime.GOOS == "dragonfly"

// The counters must not exceed getrusage taken after the call. Where they are
// process-wide, they must also be at least getrusage taken before it.
func TestNumCtxSwitchesMatchesGetrusage(t *testing.T) {
	p, err := NewProcess(int32(os.Getpid()))
	require.NoError(t, err)

	before := selfRusage(t)
	got, err := p.NumCtxSwitches()
	after := selfRusage(t)
	require.NoError(t, err)

	assert.Positive(t, got.Voluntary+got.Involuntary)
	assert.LessOrEqual(t, got.Voluntary, int64(after.Nvcsw))
	assert.LessOrEqual(t, got.Involuntary, int64(after.Nivcsw))
	if processWideRusage {
		assert.GreaterOrEqual(t, got.Voluntary, int64(before.Nvcsw))
		assert.GreaterOrEqual(t, got.Involuntary, int64(before.Nivcsw))
	}
}

func TestPageFaultsMatchesGetrusage(t *testing.T) {
	p, err := NewProcess(int32(os.Getpid()))
	require.NoError(t, err)

	before := selfRusage(t)
	got, err := p.PageFaults()
	after := selfRusage(t)
	require.NoError(t, err)

	assert.Positive(t, got.MinorFaults)
	assert.LessOrEqual(t, got.MinorFaults, uint64(after.Minflt))
	assert.LessOrEqual(t, got.MajorFaults, uint64(after.Majflt))
	if processWideRusage {
		assert.GreaterOrEqual(t, got.MinorFaults, uint64(before.Minflt))
		assert.GreaterOrEqual(t, got.MajorFaults, uint64(before.Majflt))
	}
}
