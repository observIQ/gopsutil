// SPDX-License-Identifier: BSD-3-Clause
package load

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSunosForks(t *testing.T) {
	// kstat -p cpu::sys:sysfork cpu::sys:sysvfork on a 2-CPU OmniOS r151060 VM; vmstat -s said
	// "569 forks" and "0 vforks" a moment later.
	out := "cpu:0:sys:sysfork\t284\ncpu:1:sys:sysfork\t283\ncpu:0:sys:sysvfork\t0\ncpu:1:sys:sysvfork\t2\n"
	n, err := parseSunosForks([]byte(out))
	require.NoError(t, err)
	assert.Equal(t, 569, n)

	_, err = parseSunosForks([]byte("cpu:0:sys:sysfork\tx\n"))
	require.Error(t, err)
	_, err = parseSunosForks(nil)
	require.Error(t, err, "no counters is an error, not 0 processes created")
}

func TestSunosProcCounts(t *testing.T) {
	dir := t.TempDir()
	psinfo := func(sname byte) []byte {
		b := make([]byte, 416)
		b[288+26] = sname
		return b
	}
	for pid, content := range map[string][]byte{
		"1": psinfo('S'), "2": psinfo('O'), "3": psinfo('R'), "4": psinfo('Z'),
		"5": make([]byte, 336), // not a 64-bit psinfo_t: counted, not running
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, pid), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, pid, "psinfo"), content, 0o600))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "self"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "6"), 0o755)) // exited before its psinfo was read

	total, running, err := sunosProcCounts(dir)
	require.NoError(t, err)
	assert.Equal(t, 5, total)
	assert.Equal(t, 2, running)
}
