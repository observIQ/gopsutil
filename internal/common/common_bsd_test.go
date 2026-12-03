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
	orig := sysctl
	t.Cleanup(func() { sysctl = orig })

	calls := 0
	sysctl = func([]int32, *byte, *uint64) unix.Errno {
		calls++
		return 0 // success, length left at 0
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

// Each sysctl runs on a fresh goroutine, whose small stack must grow during
// the call. On OpenBSD the call path can move the stack, so a result length
// kept on the stack is lost and the read comes back empty.
func TestCallSyscallFreshGoroutines(t *testing.T) {
	const n = 32
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		go func() {
			buf, length, err := CallSyscall([]int32{1, 1}) // kern.ostype
			switch {
			case err != nil:
				errs <- err.Error()
			case length == 0 || len(buf) == 0:
				errs <- "empty result"
			default:
				errs <- ""
			}
		}()
	}
	failed := 0
	for i := 0; i < n; i++ {
		if msg := <-errs; msg != "" {
			failed++
			t.Log(msg)
		}
	}
	if failed != 0 {
		t.Fatalf("%d of %d fresh-goroutine sysctl calls failed", failed, n)
	}
}
