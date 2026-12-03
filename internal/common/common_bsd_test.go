// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || openbsd || netbsd

package common

import (
	"testing"

	"golang.org/x/sys/unix"
)

// A sysctl that reports a zero-length result (for example the arguments of a
// kernel thread) succeeded, so CallSyscall must return a nil error rather than
// a non-nil error wrapping errno 0.
func TestCallSyscallZeroLength(t *testing.T) {
	orig := sysctlSyscall6
	t.Cleanup(func() { sysctlSyscall6 = orig })

	calls := 0
	sysctlSyscall6 = func(_, _, _, _, _, _, _ uintptr) (uintptr, uintptr, unix.Errno) {
		calls++
		return 0, 0, 0 // success, length left at 0
	}

	buf, length, err := CallSyscall([]int32{1, 2, 3})
	if err != nil {
		t.Fatalf("CallSyscall returned error %v (%T) for a zero-length result, want nil", err, err)
	}
	if length != 0 || len(buf) != 0 {
		t.Fatalf("CallSyscall = (%d bytes, length %d), want empty", len(buf), length)
	}
	if calls != 1 {
		t.Fatalf("sysctl called %d times, want 1 (no second call for an empty result)", calls)
	}
}
