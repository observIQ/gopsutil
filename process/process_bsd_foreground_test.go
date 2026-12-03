// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || openbsd || netbsd || dragonfly

package process

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Foreground must not need the ps command. ps marks a process "+" when it has
// a controlling terminal and its process group is the terminal's foreground
// group, so the expected value comes from /dev/tty and TIOCGPGRP. Run the
// test both with and without a terminal to cover both answers.
func TestForegroundWithoutPs(t *testing.T) {
	want := false
	if tty, err := os.Open("/dev/tty"); err == nil {
		tpgid, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCGPGRP)
		tty.Close()
		require.NoError(t, err)
		want = tpgid == unix.Getpgrp()
	}
	t.Logf("expect foreground=%v", want)

	t.Setenv("PATH", "")
	p, err := NewProcess(int32(os.Getpid()))
	require.NoError(t, err)
	got, err := p.Foreground()
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
