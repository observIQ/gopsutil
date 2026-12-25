// SPDX-License-Identifier: BSD-3-Clause
//go:build aix

package common

import (
	"os"
	"strconv"
)

// Process states from sys/proc.h. An active process can run, wait or sleep, which only its threads show.
const (
	aixProcCreated = 4 // SIDL
	aixProcZombie  = 5 // SZOMB
	aixProcStopped = 6 // SSTOP
)

// AIXProcessStates returns the state letter of each process, as ps prints it on Linux: R, S, D, T, Z,
// or I for an idle one. idle tells whether a kernel process is one that runs when a CPU has no work.
func AIXProcessStates(procs []AIXProcess, threads []AIXThread, idle func(pid int32) bool) map[int32]string {
	runnable, blocked := map[int32]bool{}, map[int32]bool{}
	for i := range threads {
		th := &threads[i]
		switch {
		case th.State == AIXThreadRunnable:
			runnable[th.Pid] = true
		case th.State == AIXThreadSleeping && AIXVMMWait(th.WaitType):
			blocked[th.Pid] = true
		}
	}

	states := make(map[int32]string, len(procs))
	for i := range procs {
		pr := &procs[i]
		switch {
		case pr.State == aixProcCreated:
			states[pr.Pid] = "I"
		case pr.State == aixProcZombie:
			states[pr.Pid] = "Z"
		case pr.State == aixProcStopped:
			states[pr.Pid] = "T"
		case runnable[pr.Pid]:
			states[pr.Pid] = "R"
			if pr.Flags&AIXProcKernel != 0 && idle(pr.Pid) {
				states[pr.Pid] = "I"
			}
		case blocked[pr.Pid]:
			states[pr.Pid] = "D"
		default:
			states[pr.Pid] = "S"
		}
	}
	return states
}

// AIXIdleProcess reports whether a kernel process is one of the "wait" processes. AIX has one for each
// logical CPU, which runs when that CPU has no work, so it can always run. Linux does not list its idle
// tasks and does not count them as running.
func AIXIdleProcess(pid int32) bool {
	const fname, size = 168, 16 // pr_fname in psinfo_t, which every user can read
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/psinfo")
	return err == nil && len(b) >= fname+size && CString(b[fname:fname+size]) == "wait"
}
