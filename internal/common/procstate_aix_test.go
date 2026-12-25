// SPDX-License-Identifier: BSD-3-Clause
//go:build aix

package common

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAIXProcessStates(t *testing.T) {
	const active = 7 // SACTIVE
	procs := []AIXProcess{
		{Pid: 1, State: active},
		{Pid: 2, State: active},
		{Pid: 3, State: active},
		{Pid: 4, State: 4},
		{Pid: 5, State: 5},
		{Pid: 6, State: 6},
		{Pid: 260, State: active, Flags: AIXProcKernel},
		{Pid: 300, State: active, Flags: AIXProcKernel},
		{Pid: 400, State: active, Flags: AIXProcKernel},
	}
	threads := []AIXThread{
		{Pid: 1, State: AIXThreadSleeping, WaitType: 1}, // TWEVENT
		{Pid: 2, State: AIXThreadSleeping, WaitType: 1},
		{Pid: 2, State: AIXThreadRunnable}, // one runnable thread is enough
		{Pid: 3, State: AIXThreadSleeping, WaitType: 1},
		{Pid: 3, State: AIXThreadSleeping, WaitType: 5}, // TWPGIN
		{Pid: 6, State: AIXThreadRunnable},
		{Pid: 260, State: AIXThreadRunnable, Flags: AIXThreadKernel},
		{Pid: 300, State: AIXThreadRunnable, Flags: AIXThreadKernel},
		{Pid: 400, State: AIXThreadSleeping, WaitType: 1, Flags: AIXThreadKernel},
	}
	got := AIXProcessStates(procs, threads, func(pid int32) bool { return pid == 260 })
	assert.Equal(t, map[int32]string{
		1: "S", 2: "R", 3: "D", 4: "I", 5: "Z", 6: "T", 260: "I", 300: "R", 400: "S",
	}, got)
}

func TestAIXIdleProcess_Live(t *testing.T) {
	procs, err := AIXProcesses()
	require.NoError(t, err)
	idle := 0
	for i := range procs {
		if AIXIdleProcess(procs[i].Pid) {
			idle++
			assert.NotZero(t, procs[i].Flags&AIXProcKernel)
		}
	}
	cpus, err := PerfstatCPUTotalStat()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, idle, int(cpus.NCPUs))
	assert.False(t, AIXIdleProcess(1))
}
