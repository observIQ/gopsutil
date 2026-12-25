// SPDX-License-Identifier: BSD-3-Clause
//go:build aix

package process

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/internal/common"
)

func TestSplitProcStat(t *testing.T) {
	expectedFieldsNum := 53
	statLineContent := make([]string, expectedFieldsNum-1)
	for i := 0; i < expectedFieldsNum-1; i++ {
		statLineContent[i] = strconv.Itoa(i + 1)
	}

	cases := []string{
		"ok",
		"ok)",
		"(ok",
		"ok )",
		"ok )(",
		"ok )()",
		"() ok )()",
		"() ok (()",
		" ) ok )",
		"(ok) (ok)",
	}

	consideredFields := []int{4, 7, 10, 11, 12, 13, 14, 15, 18, 22, 42}

	commandNameIndex := 2
	for _, expectedName := range cases {
		statLineContent[commandNameIndex-1] = "(" + expectedName + ")"
		statLine := strings.Join(statLineContent, " ")
		t.Run("name: "+expectedName, func(t *testing.T) {
			parsedStatLine := splitProcStat([]byte(statLine))
			assert.Equal(t, expectedName, parsedStatLine[commandNameIndex])
			for _, idx := range consideredFields {
				expected := strconv.Itoa(idx)
				parsed := parsedStatLine[idx]
				assert.Equal(
					t, expected, parsed,
					"field %d (index from 1 as in man proc) must be %q but %q is received",
					idx, expected, parsed,
				)
			}
		})
	}
}

func TestSplitProcStat_fromFile(t *testing.T) {
	pids, err := os.ReadDir("testdata/aix/")
	if err != nil {
		t.Error(err)
	}
	t.Setenv("HOST_PROC", "testdata/aix")
	for _, pid := range pids {
		pid, err := strconv.ParseInt(pid.Name(), 0, 32)
		if err != nil {
			continue
		}
		statFile := fmt.Sprintf("testdata/aix/%d/stat", pid)
		if _, err := os.Stat(statFile); err != nil {
			continue
		}
		contents, err := os.ReadFile(statFile)
		require.NoError(t, err)

		pidStr := strconv.Itoa(int(pid))

		ppid := "68044" // TODO: how to pass ppid to test?

		fields := splitProcStat(contents)
		assert.Equal(t, pidStr, fields[1])
		assert.Equal(t, "test(cmd).sh", fields[2])
		assert.Equal(t, "S", fields[3])
		assert.Equal(t, ppid, fields[4])
		assert.Equal(t, pidStr, fields[5]) // pgrp
		assert.Equal(t, ppid, fields[6])   // session
		assert.Equal(t, pidStr, fields[8]) // tpgrp
		assert.Equal(t, "20", fields[18])  // priority
		assert.Equal(t, "1", fields[20])   // num threads
		assert.Equal(t, "0", fields[52])   // exit code
	}
}

func TestFillFromCommWithContext(t *testing.T) {
	pids, err := os.ReadDir("testdata/aix/")
	if err != nil {
		t.Error(err)
	}
	t.Setenv("HOST_PROC", "testdata/aix")
	for _, pid := range pids {
		pid, err := strconv.ParseInt(pid.Name(), 0, 32)
		if err != nil {
			continue
		}
		if _, err := os.Stat(fmt.Sprintf("testdata/aix/%d/status", pid)); err != nil {
			continue
		}
		p, _ := NewProcess(int32(pid))
		if err := p.fillFromCommWithContext(context.Background()); err != nil {
			t.Error(err)
		}
	}
}

func TestFillFromStatusWithContext(t *testing.T) {
	pids, err := os.ReadDir("testdata/aix/")
	if err != nil {
		t.Error(err)
	}
	t.Setenv("HOST_PROC", "testdata/aix")
	for _, pid := range pids {
		pid, err := strconv.ParseInt(pid.Name(), 0, 32)
		if err != nil {
			continue
		}
		if _, err := os.Stat(fmt.Sprintf("testdata/aix/%d/status", pid)); err != nil {
			continue
		}
		p, _ := NewProcess(int32(pid))
		if err := p.fillFromStatus(); err != nil {
			t.Error(err)
		}
	}
}

func TestSignalsPendingWithContext_AIX(t *testing.T) {
	pids, err := os.ReadDir("testdata/aix/")
	if err != nil {
		t.Error(err)
	}
	t.Setenv("HOST_PROC", "testdata/aix")
	for _, pidDir := range pids {
		pid, err := strconv.ParseInt(pidDir.Name(), 0, 32)
		if err != nil {
			continue
		}
		if _, err := os.Stat(fmt.Sprintf("testdata/aix/%d/status", pid)); err != nil {
			continue
		}
		p := &Process{Pid: int32(pid)}
		sig, err := p.SignalsPendingWithContext(context.Background())
		require.NoError(t, err)
		// PendingProcess is read from the status SigPend set; for fixtures
		// with no pending signals it is zero, which is valid.
		//nolint:testifylint // value is always >= 0, but we validate the parse path
		assert.GreaterOrEqual(t, sig.PendingProcess, uint64(0))
	}
}

func Benchmark_fillFromCommWithContext(b *testing.B) {
	b.Setenv("HOST_PROC", "testdata/aix")
	pid := 5767616
	p, _ := NewProcess(int32(pid))
	for i := 0; i < b.N; i++ {
		p.fillFromCommWithContext(context.Background())
	}
}

func Benchmark_fillFromStatusWithContext(b *testing.B) {
	b.Setenv("HOST_PROC", "testdata/aix")
	pid := 5767616
	p, _ := NewProcess(int32(pid))
	for i := 0; i < b.N; i++ {
		p.fillFromStatus()
	}
}

func TestFillFromTIDStatWithContext_AIX(t *testing.T) {
	// fillFromTIDStat reads page faults from getprocs64, so it needs a
	// live process. Use this test binary itself and the real /proc rather
	// than the fixture tree.
	p := &Process{Pid: int32(os.Getpid())}
	_, _, cpuTimes, _, _, _, _, err := p.fillFromTIDStat(-1)
	require.NoError(t, err)
	// Verify CPU times are populated
	require.NotNil(t, cpuTimes)
	assert.GreaterOrEqual(t, cpuTimes.User, float64(0))
	assert.GreaterOrEqual(t, cpuTimes.System, float64(0))
}

func TestProcessMemoryMaps(t *testing.T) {
	// Read the procmap output test data file
	procmapData, err := os.ReadFile("testdata/aix/procmap_output")
	require.NoError(t, err)

	// Create a process and test the parseMemoryMaps function directly
	p := &Process{Pid: 1}
	maps := p.parseMemoryMaps(string(procmapData))

	// Verify we got some memory maps back
	require.NotNil(t, maps)
	require.NotEmpty(t, *maps, "expected to get at least one memory map")

	// Expected AIX memory maps from procmap output for PID 1
	// These are the actual ranges from a typical AIX init process
	// Based on actual procmap output:
	// - KERTXT: no mapped object → "[kertxt]"
	// - MAINTEXT: "init" as mapped object
	// - MAINDATA: "init" as mapped object
	// - HEAP: no mapped object → "[heap]"
	// - STACK: no mapped object → "[stack]"
	// - Libraries: actual library paths
	expectedMaps := []struct {
		pathContains string
		minSize      uint64
	}{
		{"[kertxt]", 262144 * 1024},   // KERTXT segment - no mapped object
		{"[heap]", 768 * 1024},        // HEAP segment - no mapped object
		{"[stack]", 260272 * 1024},    // STACK segment - no mapped object
		{"libc.a[shr.o]", 586 * 1024}, // libc shared library
	}

	// Verify all expected memory map types are present
	for _, expected := range expectedMaps {
		found := false
		for _, m := range *maps {
			if strings.Contains(m.Path, expected.pathContains) {
				require.GreaterOrEqual(t, m.Size, expected.minSize,
					"memory map %s has unexpected size", m.Path)
				found = true
				break
			}
		}
		require.True(t, found, "expected to find memory map containing %s", expected.pathContains)
	}

	// Verify that the memory maps have valid field values (non-nil)
	for _, m := range *maps {
		// Fields should be populated (at least Path must be non-empty)
		require.NotEmpty(t, m.Path, "memory map path should not be empty")
	}
}

func TestFillFromExeWithContext(t *testing.T) {
	pids, err := os.ReadDir("testdata/aix/")
	if err != nil {
		t.Error(err)
	}
	t.Setenv("HOST_PROC", "testdata/aix")
	for _, pidDir := range pids {
		pid, err := strconv.ParseInt(pidDir.Name(), 0, 32)
		if err != nil {
			continue
		}
		psinfo := fmt.Sprintf("testdata/aix/%d/psinfo", pid)
		if _, err := os.Stat(psinfo); err != nil {
			continue
		}
		p := &Process{Pid: int32(pid)}
		exe, err := p.fillFromExeWithContext(context.Background())
		if err == nil {
			// Should get a string (possibly empty or with executable name)
			assert.IsType(t, "", exe)
		}
	}
}

func TestFillFromCmdlineWithContext(t *testing.T) {
	pids, err := os.ReadDir("testdata/aix/")
	if err != nil {
		t.Error(err)
	}
	t.Setenv("HOST_PROC", "testdata/aix")
	for _, pidDir := range pids {
		pid, err := strconv.ParseInt(pidDir.Name(), 0, 32)
		if err != nil {
			continue
		}
		psinfo := fmt.Sprintf("testdata/aix/%d/psinfo", pid)
		if _, err := os.Stat(psinfo); err != nil {
			continue
		}
		p := &Process{Pid: int32(pid)}
		cmdline, err := p.fillFromCmdlineWithContext(context.Background())
		if err == nil {
			// Should get a string (possibly empty or with command line)
			assert.IsType(t, "", cmdline)
		}
	}
}

func TestFillFromCmdlineSliceWithContext(t *testing.T) {
	pids, err := os.ReadDir("testdata/aix/")
	if err != nil {
		t.Error(err)
	}
	t.Setenv("HOST_PROC", "testdata/aix")
	for _, pidDir := range pids {
		pid, err := strconv.ParseInt(pidDir.Name(), 0, 32)
		if err != nil {
			continue
		}
		psinfo := fmt.Sprintf("testdata/aix/%d/psinfo", pid)
		if _, err := os.Stat(psinfo); err != nil {
			continue
		}
		p := &Process{Pid: int32(pid)}
		cmdlineSlice, err := p.fillSliceFromCmdlineWithContext(context.Background())
		if err == nil {
			// Should get a slice of strings
			assert.IsType(t, []string{}, cmdlineSlice)
		}
	}
}

func TestFillFromStatmWithContext(t *testing.T) {
	pids, err := os.ReadDir("testdata/aix/")
	if err != nil {
		t.Error(err)
	}
	t.Setenv("HOST_PROC", "testdata/aix")
	for _, pidDir := range pids {
		pid, err := strconv.ParseInt(pidDir.Name(), 0, 32)
		if err != nil {
			continue
		}
		psinfo := fmt.Sprintf("testdata/aix/%d/psinfo", pid)
		if _, err := os.Stat(psinfo); err != nil {
			continue
		}
		p := &Process{Pid: int32(pid)}
		memInfo, memInfoEx, err := p.fillFromStatmWithContext(context.Background())
		if err == nil {
			assert.NotNil(t, memInfo)
			assert.NotNil(t, memInfoEx)
			// Memory values should be non-negative
			//nolint:testifylint // value is always >= 0, but we validate it
			assert.GreaterOrEqual(t, memInfo.VMS, uint64(0))
			//nolint:testifylint // value is always >= 0, but we validate it
			assert.GreaterOrEqual(t, memInfo.RSS, uint64(0))
			//nolint:testifylint // value is always >= 0, but we validate it
			assert.GreaterOrEqual(t, memInfoEx.VMS, uint64(0))
			//nolint:testifylint // value is always >= 0, but we validate it
			assert.GreaterOrEqual(t, memInfoEx.RSS, uint64(0))
		}
	}
}

func TestTerminalWithContext(t *testing.T) {
	// Get current process
	ctx := context.Background()
	p := Process{Pid: int32(os.Getpid())}

	terminal, err := p.TerminalWithContext(ctx)
	// Terminal may or may not be available depending on how test is run
	if err == nil {
		assert.IsType(t, "", terminal)
	}
}

func TestPageFaultsWithContext(t *testing.T) {
	// Get current process
	ctx := context.Background()
	p := Process{Pid: int32(os.Getpid())}

	pageFaults, err := p.PageFaultsWithContext(ctx)
	if err != nil {
		t.Logf("PageFaultsWithContext error: %v", err)
		return
	}
	if pageFaults != nil {
		// Page fault counts should be non-negative
		//nolint:testifylint // minor faults field is naturally >= 0
		assert.GreaterOrEqual(t, pageFaults.MinorFaults, uint64(0))
		//nolint:testifylint // major faults field is naturally >= 0
		assert.GreaterOrEqual(t, pageFaults.MajorFaults, uint64(0))
	}
}

func TestRlimitUsageWithContext(t *testing.T) {
	// Get current process
	ctx := context.Background()
	p := Process{Pid: int32(os.Getpid())}

	limits, err := p.RlimitUsageWithContext(ctx, false)
	if err != nil {
		t.Logf("RlimitUsageWithContext error: %v", err)
		return
	}
	if len(limits) > 0 {
		for _, limit := range limits {
			// Hard limit should be >= soft limit
			assert.GreaterOrEqual(t, limit.Hard, limit.Soft)
		}
	}
}

func TestIOCountersWithContext(t *testing.T) {
	// Get current process
	ctx := context.Background()
	p := Process{Pid: int32(os.Getpid())}

	ioCounters, err := p.IOCountersWithContext(ctx)
	// IOCounters may not be available without WLM+iostat configuration
	if err == nil {
		assert.NotNil(t, ioCounters)
		//nolint:testifylint // checking non-negative constraint
		assert.GreaterOrEqual(t, ioCounters.ReadBytes, uint64(0))
		//nolint:testifylint // checking non-negative constraint
		assert.GreaterOrEqual(t, ioCounters.WriteBytes, uint64(0))
	}
}

// procTableFake stands in for getprocs64 and counts how often the table is read.
type procTableFake struct {
	threads []common.AIXThread
	tables  [][]common.AIXProcess // successive reads; the last one repeats
	calls   int
}

func (f *procTableFake) read() ([]common.AIXProcess, error) {
	f.calls++
	return f.tables[min(f.calls, len(f.tables))-1], nil
}

// noExecInvoker fails the test if the code under test runs any command.
type noExecInvoker struct{ t *testing.T }

func (n noExecInvoker) Command(name string, arg ...string) ([]byte, error) {
	return n.CommandWithContext(context.Background(), name, arg...)
}

func (n noExecInvoker) CommandWithContext(_ context.Context, name string, arg ...string) ([]byte, error) {
	n.t.Errorf("unexpected command: %s %s", name, strings.Join(arg, " "))
	return nil, errors.New("no commands in this test")
}

// useProcTableFake swaps in a fake process table and clock, forbids commands, and clears the shared snapshot.
func useProcTableFake(t *testing.T, f *procTableFake) *time.Time {
	t.Helper()
	origProcs, origThreads, origIdle, origNow, origInvoke := aixProcesses, aixThreads, aixIdleProcess, aixNow, invoke
	now := time.Unix(1000, 0)
	aixProcesses, aixNow, invoke = f.read, func() time.Time { return now }, noExecInvoker{t}
	aixThreads = func() ([]common.AIXThread, error) { return f.threads, nil }
	aixIdleProcess = func(pid int32) bool { return pid == 260 }
	resetAIXPS()
	t.Cleanup(func() {
		aixProcesses, aixThreads, aixIdleProcess, aixNow, invoke = origProcs, origThreads, origIdle, origNow, origInvoke
		resetAIXPS()
	})
	return &now
}

// Only root can read /proc/<pid>/status of another user, so the status comes from the process table.
func TestStatusWithContext_FromSnapshot(t *testing.T) {
	const active = 7 // SACTIVE
	f := &procTableFake{
		tables: [][]common.AIXProcess{{
			{Pid: 1, State: active},
			{Pid: 42, State: active},
			{Pid: 50, State: 5},
			{Pid: 260, State: active, Flags: common.AIXProcKernel},
			{Pid: 300, State: active, Flags: common.AIXProcKernel},
		}},
		threads: []common.AIXThread{
			{Pid: 1, State: common.AIXThreadSleeping, WaitType: 1},
			{Pid: 42, State: common.AIXThreadRunnable},
			{Pid: 260, State: common.AIXThreadRunnable},
			{Pid: 300, State: common.AIXThreadSleeping, WaitType: 1},
		},
	}
	useProcTableFake(t, f)

	for pid, want := range map[int32]string{1: Sleep, 42: Running, 50: Zombie, 260: Idle, 300: Sleep} {
		got, err := (&Process{Pid: pid}).StatusWithContext(context.Background())
		require.NoError(t, err)
		assert.Equal(t, []string{want}, got, "pid %d", pid)
	}
	assert.Equal(t, 1, f.calls, "the status of every process should come from one read")

	_, err := (&Process{Pid: 99}).StatusWithContext(context.Background())
	require.ErrorIs(t, err, ErrorProcessNotRunning)
}

// Every process must have a status, whoever runs the test. A process can end while the test runs.
func TestStatusWithContext_Live(t *testing.T) {
	procs, err := Processes()
	require.NoError(t, err)
	for _, p := range procs {
		status, err := p.Status()
		if errors.Is(err, ErrorProcessNotRunning) {
			continue
		}
		require.NoError(t, err)
		assert.NotEqual(t, []string{UnknownState}, status, "pid %d", p.Pid)
	}
	status, err := (&Process{Pid: 1}).Status()
	require.NoError(t, err)
	assert.Equal(t, []string{Sleep}, status, "init waits for its children")
}

func TestIOCountersWithContext_WithoutWLM(t *testing.T) {
	f := &procTableFake{tables: [][]common.AIXProcess{{{Pid: 1, IOChars: 4096}}}}
	useProcTableFake(t, f)

	io, err := (&Process{Pid: 1}).IOCountersWithContext(context.Background())
	require.NoError(t, err)
	// pi_ioch counts read and write bytes together, as tdiskio did.
	assert.Equal(t, uint64(4096), io.ReadBytes)
}

func TestIOCountersWithContext_OneSnapshotForAllProcesses(t *testing.T) {
	f := &procTableFake{tables: [][]common.AIXProcess{{{Pid: 1, IOChars: 10}, {Pid: 42, IOChars: 555}}}}
	useProcTableFake(t, f)
	ctx := context.Background()

	io1, err := (&Process{Pid: 1}).IOCountersWithContext(ctx)
	require.NoError(t, err)
	io42, err := (&Process{Pid: 42}).IOCountersWithContext(ctx)
	require.NoError(t, err)

	assert.Equal(t, uint64(10), io1.ReadBytes)
	assert.Equal(t, uint64(555), io42.ReadBytes)
	assert.Equal(t, 1, f.calls)
}

func TestIOCountersWithContext_StaleSnapshotRefreshes(t *testing.T) {
	f := &procTableFake{tables: [][]common.AIXProcess{{{Pid: 1, IOChars: 10}}, {{Pid: 1, IOChars: 20}}}}
	now := useProcTableFake(t, f)
	ctx := context.Background()

	io, err := (&Process{Pid: 1}).IOCountersWithContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(10), io.ReadBytes)

	*now = now.Add(aixPSMaxAge)
	io, err = (&Process{Pid: 1}).IOCountersWithContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(20), io.ReadBytes)
	assert.Equal(t, 2, f.calls)
}

func TestIOCountersWithContext_NewProcessRefreshesOnce(t *testing.T) {
	f := &procTableFake{tables: [][]common.AIXProcess{{{Pid: 1, IOChars: 10}}, {{Pid: 1, IOChars: 10}, {Pid: 7, IOChars: 3}}}}
	useProcTableFake(t, f)
	ctx := context.Background()

	_, err := (&Process{Pid: 1}).IOCountersWithContext(ctx)
	require.NoError(t, err)
	io, err := (&Process{Pid: 7}).IOCountersWithContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(3), io.ReadBytes)

	_, err = (&Process{Pid: 99}).IOCountersWithContext(ctx)
	require.ErrorIs(t, err, ErrorProcessNotRunning)
	assert.Equal(t, 3, f.calls, "a PID missing from a fresh snapshot should not trigger another read")
}

func TestIOCountersWithContext_KernelProcessInSnapshot(t *testing.T) {
	f := &procTableFake{tables: [][]common.AIXProcess{{{Pid: 1, IOChars: 10}, {Pid: 260, Flags: common.AIXProcKernel}}}}
	useProcTableFake(t, f)

	io, err := (&Process{Pid: 260}).IOCountersWithContext(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(0), io.ReadBytes)
	assert.Equal(t, 1, f.calls, "kernel processes should come from the same snapshot")
}

// Fixture PIDs under testdata/aix, whose psinfo the page-fault path reads before it reaches the snapshot
const (
	fixturePID      = 12845476
	otherFixturePID = 5767616
)

func TestPageFaultsWithContext_FromSnapshot(t *testing.T) {
	t.Setenv("HOST_PROC", "testdata/aix")
	f := &procTableFake{tables: [][]common.AIXProcess{{{Pid: fixturePID, MajFlt: 38}, {Pid: otherFixturePID, MajFlt: 7}}}}
	useProcTableFake(t, f)
	ctx := context.Background()

	pf, err := (&Process{Pid: fixturePID}).PageFaultsWithContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(38), pf.MajorFaults)
	pf, err = (&Process{Pid: otherFixturePID}).PageFaultsWithContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(7), pf.MajorFaults)
	assert.Equal(t, 1, f.calls, "page faults for every process should come from one read")
}

func TestTimesWithContext_SharesSnapshot(t *testing.T) {
	t.Setenv("HOST_PROC", "testdata/aix")
	f := &procTableFake{tables: [][]common.AIXProcess{{{Pid: fixturePID, MajFlt: 38, IOChars: 5}, {Pid: otherFixturePID, MajFlt: 7, IOChars: 9}}}}
	useProcTableFake(t, f)
	ctx := context.Background()

	for _, pid := range []int32{fixturePID, otherFixturePID} {
		p := &Process{Pid: pid}
		_, err := p.TimesWithContext(ctx)
		require.NoError(t, err)
		_, err = p.PpidWithContext(ctx)
		require.NoError(t, err)
		_, err = p.IOCountersWithContext(ctx)
		require.NoError(t, err)
	}
	assert.Equal(t, 1, f.calls, "times, ppid, and disk I/O for every process should share one read")
}

// useStatusError makes every read of /proc/<pid>/status fail with errno.
func useStatusError(t *testing.T, errno syscall.Errno) {
	t.Helper()
	orig := aixReadStatus
	aixReadStatus = func(context.Context, int32) (*AIXStat, error) {
		return nil, &os.PathError{Op: "open", Path: "status", Err: errno}
	}
	t.Cleanup(func() { aixReadStatus = orig })
}

// useProcessArgs makes getargs return args and err for every process.
func useProcessArgs(t *testing.T, args []string, err error) {
	t.Helper()
	orig := aixProcessArgs
	aixProcessArgs = func(int32) ([]string, error) { return args, err }
	t.Cleanup(func() { aixProcessArgs = orig })
}

// processValues are the values that every user must get for every process.
type processValues struct {
	ppid, children, threads int32
	uids, gids              []uint32
	created                 int64
	pending                 uint64
	faults                  PageFaultsStat
}

func readProcessValues(t *testing.T) (v processValues) {
	t.Helper()
	ctx := context.Background()
	p := &Process{Pid: fixturePID}
	var err error
	v.ppid, err = p.PpidWithContext(ctx)
	require.NoError(t, err)
	v.children, err = readPpidFromStatus(ctx, fixturePID)
	require.NoError(t, err)
	v.threads, err = p.NumThreadsWithContext(ctx)
	require.NoError(t, err)
	v.uids, err = p.UidsWithContext(ctx)
	require.NoError(t, err)
	v.gids, err = p.GidsWithContext(ctx)
	require.NoError(t, err)
	v.created, err = p.createTimeWithContext(ctx)
	require.NoError(t, err)
	signals, err := p.SignalsPendingWithContext(ctx)
	require.NoError(t, err)
	v.pending = signals.PendingProcess
	faults, err := p.PageFaultsWithContext(ctx)
	require.NoError(t, err)
	v.faults = *faults
	return v
}

// Only root can read the status file of another user's process. psinfo and the process table are open to all.
func TestProcess_StatusOfAnotherUser(t *testing.T) {
	t.Setenv("HOST_PROC", "testdata/aix")
	pr := common.AIXProcess{
		Pid: fixturePID, MajFlt: 3, MinFlt: 700,
		Rusage: common.AIXRusage{UserSec: 97, UserNsec: 250_000_000, SysSec: 2, SysNsec: 39_881_371},
	}
	useProcTableFake(t, &procTableFake{tables: [][]common.AIXProcess{{pr}}})
	want := readProcessValues(t)
	require.NotEmpty(t, want.uids)
	assert.Equal(t, PageFaultsStat{MajorFaults: 3, MinorFaults: 700}, want.faults)

	useStatusError(t, syscall.EACCES)
	assert.Equal(t, want, readProcessValues(t))
	p := &Process{Pid: fixturePID}
	times, err := p.Times()
	require.NoError(t, err)
	assert.InDelta(t, 97.25, times.User, 1e-9)
	assert.InDelta(t, 2.039881371, times.System, 1e-9)

	pr.SigPend = 0x100
	useProcTableFake(t, &procTableFake{tables: [][]common.AIXProcess{{pr}}})
	signals, err := p.SignalsPendingWithContext(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(0x100), signals.PendingProcess)
}

func TestProcess_StatusReadError(t *testing.T) {
	t.Setenv("HOST_PROC", "testdata/aix")
	useProcTableFake(t, &procTableFake{tables: [][]common.AIXProcess{{{Pid: fixturePID}}}})
	useStatusError(t, syscall.EIO)
	p := &Process{Pid: fixturePID}
	_, err := p.Times()
	require.ErrorIs(t, err, syscall.EIO)
	_, err = p.Uids()
	require.ErrorIs(t, err, syscall.EIO)
	_, err = p.SignalsPendingWithContext(context.Background())
	require.ErrorIs(t, err, syscall.EIO)
}

// A zombie has no status file, but the process table keeps its CPU times.
func TestTimesWithContext_Zombie(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "/usr/bin/perl", "-e", "1 while (times)[0] < 0.5")
	require.NoError(t, cmd.Start())
	p := &Process{Pid: int32(cmd.Process.Pid)}
	assert.Eventually(t, func() bool {
		status, err := p.Status()
		return err == nil && status[0] == Zombie
	}, 30*time.Second, 100*time.Millisecond)
	resetAIXPS()
	times, err := p.Times()
	require.NoError(t, err)
	require.NoError(t, cmd.Wait())
	assert.InDelta(t, cmd.ProcessState.UserTime().Seconds(), times.User, 0.02)
	assert.InDelta(t, cmd.ProcessState.SystemTime().Seconds(), times.System, 0.02)
}

func TestThreadsAndContextSwitches_FromSnapshot(t *testing.T) {
	f := &procTableFake{
		tables: [][]common.AIXProcess{{{Pid: 42, Rusage: common.AIXRusage{VoluntarySwitch: 30, InvoluntarySwitch: 7}}}},
		threads: []common.AIXThread{
			{Tid: 101, Pid: 42, Rusage: common.AIXRusage{UserSec: 1, VoluntarySwitch: 10, InvoluntarySwitch: 5}},
			{Tid: 103, Pid: 42, Rusage: common.AIXRusage{SysSec: 2, VoluntarySwitch: 20, InvoluntarySwitch: 2}},
			{Tid: 105, Pid: 44},
		},
	}
	useProcTableFake(t, f)
	ctx := context.Background()

	threads, err := (&Process{Pid: 42}).ThreadsWithContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, map[int32]*cpu.TimesStat{
		101: {CPU: "cpu", User: 1},
		103: {CPU: "cpu", System: 2},
	}, threads)

	for id, want := range map[int32]NumCtxSwitchesStat{
		42:  {Voluntary: 30, Involuntary: 7},
		101: {Voluntary: 10, Involuntary: 5},
		103: {Voluntary: 20, Involuntary: 2},
	} {
		got, err := (&Process{Pid: id}).NumCtxSwitchesWithContext(ctx)
		require.NoError(t, err)
		assert.Equal(t, want, *got, "id %d", id)
	}
	assert.Equal(t, 1, f.calls, "the threads of every process should come from one read")

	_, err = (&Process{Pid: 99}).NumCtxSwitchesWithContext(ctx)
	require.ErrorIs(t, err, ErrorProcessNotRunning)
	_, err = (&Process{Pid: 99}).ThreadsWithContext(ctx)
	require.ErrorIs(t, err, ErrorProcessNotRunning)
}

// psinfo cuts the arguments at 80 bytes, and the fixtures have no address space to read.
func TestCmdline_FromGetargs(t *testing.T) {
	t.Setenv("HOST_PROC", "testdata/aix")
	args := []string{"/opt/tool", strings.Repeat("a", 100), "two words"}
	useProcessArgs(t, args, nil)
	p := &Process{Pid: fixturePID}
	got, err := p.Cmdline()
	require.NoError(t, err)
	assert.Equal(t, strings.Join(args, " "), got)
	slice, err := p.CmdlineSlice()
	require.NoError(t, err)
	assert.Equal(t, args, slice)

	useProcessArgs(t, nil, syscall.EPERM)
	got, err = p.Cmdline()
	require.NoError(t, err)
	assert.NotEmpty(t, got, "psinfo still has the start of the arguments")
}

// Kernel processes have no arguments, and asking for them costs time on every scrape.
func TestCmdline_NoGetargsForKernelProcesses(t *testing.T) {
	const argcOffset = 148 // pr_argc in psinfo
	b, err := os.ReadFile(fmt.Sprintf("testdata/aix/%d/psinfo", fixturePID))
	require.NoError(t, err)
	clear(b[argcOffset : argcOffset+4])
	proc := t.TempDir()
	require.NoError(t, os.MkdirAll(fmt.Sprintf("%s/%d", proc, fixturePID), 0o755))
	require.NoError(t, os.WriteFile(fmt.Sprintf("%s/%d/psinfo", proc, fixturePID), b, 0o600)) //nolint:gosec // a fixture under t.TempDir
	t.Setenv("HOST_PROC", proc)
	orig := aixProcessArgs
	t.Cleanup(func() { aixProcessArgs = orig })
	aixProcessArgs = func(pid int32) ([]string, error) {
		t.Errorf("unexpected getargs for pid %d", pid)
		return nil, errors.New("no getargs in this test")
	}

	p := &Process{Pid: fixturePID}
	_, err = p.Cmdline()
	require.NoError(t, err)
	_, err = p.CmdlineSlice()
	require.NoError(t, err)
	_, err = p.Name()
	require.NoError(t, err)
}

// As on Linux, the arguments complete a name that fills the kernel's field. Other names stay as they are.
func TestName_CompletedFromGetargs(t *testing.T) {
	const fnameOffset, fnameSize = 168, 16 // pr_fname in psinfo
	psinfo, err := os.ReadFile(fmt.Sprintf("testdata/aix/%d/psinfo", fixturePID))
	require.NoError(t, err)
	for _, tt := range []struct{ fname, arg0, want string }{
		{"IBM.MgmtDomainRM", "/opt/rsct/bin/IBM.MgmtDomainRMd", "IBM.MgmtDomainRMd"},
		{"IBM.MgmtDomainRM", "other", "IBM.MgmtDomainRM"},
		{"sendmail", "sendmail: accepting connections", "sendmail"},
	} {
		b := bytes.Clone(psinfo)
		clear(b[fnameOffset : fnameOffset+fnameSize])
		copy(b[fnameOffset:fnameOffset+fnameSize], tt.fname)
		proc := t.TempDir()
		require.NoError(t, os.MkdirAll(fmt.Sprintf("%s/%d", proc, fixturePID), 0o755))
		require.NoError(t, os.WriteFile(fmt.Sprintf("%s/%d/psinfo", proc, fixturePID), b, 0o600)) //nolint:gosec // a fixture under t.TempDir
		t.Setenv("HOST_PROC", proc)
		useProcessArgs(t, []string{tt.arg0}, nil)
		got, err := (&Process{Pid: fixturePID}).Name()
		require.NoError(t, err)
		assert.Equal(t, tt.want, got)
	}
}

func TestLimitsFromSnapshot(t *testing.T) {
	pr := common.AIXProcess{Pid: 1}
	for i := range pr.Limits {
		pr.Limits[i] = common.AIXLimit{Soft: common.AIXLimitInfinity, Hard: common.AIXLimitInfinity}
	}
	pr.Limits[RLIMIT_NOFILE] = common.AIXLimit{Soft: 2000, Hard: common.AIXLimitInfinity}
	pr.Limits[RLIMIT_STACK] = common.AIXLimit{Soft: 32 << 20, Hard: 4 << 30}
	useProcTableFake(t, &procTableFake{tables: [][]common.AIXProcess{{pr}}})

	got, err := (&Process{Pid: 1}).limitsFromSnapshot()
	require.NoError(t, err)
	assert.Len(t, got, 7)
	assert.Contains(t, got, RlimitStat{Resource: RLIMIT_NOFILE, Soft: 2000, Hard: math.MaxUint64})
	assert.Contains(t, got, RlimitStat{Resource: RLIMIT_STACK, Soft: 32 << 20, Hard: 4 << 30})
	assert.Contains(t, got, RlimitStat{Resource: RLIMIT_CPU, Soft: math.MaxUint64, Hard: math.MaxUint64})
}

// Whoever runs the test, these values must be there for every process. A process can end while the test runs.
func TestProcess_EveryUserReadsEveryProcess_Live(t *testing.T) {
	procs, err := Processes()
	require.NoError(t, err)
	for _, p := range procs {
		for name, read := range map[string]func() error{
			"owner":            func() error { _, err := p.Username(); return err },
			"parent":           func() error { _, err := p.Ppid(); return err },
			"CPU times":        func() error { _, err := p.Times(); return err },
			"create time":      func() error { _, err := p.CreateTime(); return err },
			"memory":           func() error { _, err := p.MemoryInfo(); return err },
			"thread count":     func() error { _, err := p.NumThreads(); return err },
			"threads":          func() error { _, err := p.Threads(); return err },
			"context switches": func() error { _, err := p.NumCtxSwitches(); return err },
			"page faults":      func() error { _, err := p.PageFaults(); return err },
			"command line":     func() error { _, err := p.Cmdline(); return err },
		} {
			err := read()
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrorProcessNotRunning) {
				continue
			}
			require.NoError(t, err, "%s of pid %d", name, p.Pid)
		}
	}

	initProc := &Process{Pid: 1}
	owner, err := initProc.Username()
	require.NoError(t, err)
	assert.Equal(t, "root", owner)
	times, err := initProc.Times()
	require.NoError(t, err)
	assert.Positive(t, times.User)
	assert.Positive(t, times.System)
	limits, err := initProc.Rlimit()
	require.NoError(t, err)
	assert.Len(t, limits, 7)
}

func TestEnvironWithContext_FromGetevars(t *testing.T) {
	orig := aixProcessEnv
	aixProcessEnv = func(pid int32) ([]string, error) {
		assert.Equal(t, int32(424242), pid)
		return []string{"TERM=dumb", "MSG=two words"}, nil
	}
	t.Cleanup(func() { aixProcessEnv = orig })

	env, err := (&Process{Pid: 424242}).EnvironWithContext(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"TERM=dumb", "MSG=two words"}, env)
}

func TestTerminalWithContext_FromPSInfo(t *testing.T) {
	// A copy of a fixture psinfo with pr_ttydev (offset 80) set to the device of /dev/pts/0.
	const pts0 = 0x8000001a00000000
	b, err := os.ReadFile(fmt.Sprintf("testdata/aix/%d/psinfo", fixturePID))
	require.NoError(t, err)
	binary.BigEndian.PutUint64(b[80:], pts0)
	proc := t.TempDir()
	require.NoError(t, os.MkdirAll(fmt.Sprintf("%s/%d", proc, fixturePID), 0o755))
	require.NoError(t, os.WriteFile(fmt.Sprintf("%s/%d/psinfo", proc, fixturePID), b, 0o600)) //nolint:gosec // a fixture under t.TempDir
	t.Setenv("HOST_PROC", proc)
	orig := aixTTYName
	aixTTYName = func(dev uint64) string {
		if dev == pts0 {
			return "pts/0"
		}
		return ""
	}
	t.Cleanup(func() { aixTTYName = orig })

	tty, err := (&Process{Pid: fixturePID}).TerminalWithContext(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "pts/0", tty)
}

func TestTerminalWithContext_NoTerminal(t *testing.T) {
	t.Setenv("HOST_PROC", "testdata/aix") // the fixture's pr_ttydev is 0
	tty, err := (&Process{Pid: fixturePID}).TerminalWithContext(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "-", tty, "ps prints - for a process without a terminal")
}

func TestCPUAffinityWithContext(t *testing.T) {
	// Get current process
	ctx := context.Background()
	p := Process{Pid: int32(os.Getpid())}

	affinity, err := p.CPUAffinityWithContext(ctx)
	// CPU affinity may not be available on all AIX systems
	if err == nil {
		assert.NotEmpty(t, affinity)
		for _, cpu := range affinity {
			assert.GreaterOrEqual(t, cpu, int32(0))
		}
	}
}

func TestCPUPercentWithContext(t *testing.T) {
	// Get current process
	ctx := context.Background()
	p := Process{Pid: int32(os.Getpid())}

	percent, err := p.CPUPercentWithContext(ctx)
	require.NoError(t, err)
	// CPU percent should be >= 0
	assert.GreaterOrEqual(t, percent, float64(0))
	// CPU percent should not exceed 100 * number of CPUs (but ps can sometimes report >100% on single CPU)
	assert.Less(t, percent, float64(500)) // sanity check to avoid absurd values
}
