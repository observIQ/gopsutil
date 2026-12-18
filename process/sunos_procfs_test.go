// SPDX-License-Identifier: BSD-3-Clause
package process

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures are /proc/<pid>/psinfo and /proc/<pid>/usage of a bash and a sleep on OmniOS
// r151060, read by a 64-bit process (procfs answers in the reader's data model). ps reported:
//
//	 PID  PPID   UID   GID NLWP  VSZ  RSS S COMMAND
//	5835  5834   100     1    1 6096 3488 S bash
//	5842  5835   100     1    1 2248 1128 S sleep
func readSunosFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "sunos", name))
	require.NoError(t, err)
	return b
}

func TestParseSunosPsinfo(t *testing.T) {
	ps, err := parseSunosPsinfo(readSunosFixture(t, "bash.psinfo"))
	require.NoError(t, err)
	assert.Equal(t, sunosPsinfo{
		nlwp: 1, pid: 5835, ppid: 5834, uid: 100, euid: 100, gid: 1, egid: 1,
		sizeKB: 6096, rssKB: 3488, startSec: 1797558969, startNsec: 817379528,
		fname: "bash", psargs: "bash -c export PATH=$PATH:/opt/gcc-14/bin; gcc -m64 -o /tmp/cat64 /tmp/cat64.c;",
		sname: 'S',
	}, ps)

	ps, err = parseSunosPsinfo(readSunosFixture(t, "sleep.psinfo"))
	require.NoError(t, err)
	assert.Equal(t, int32(5842), ps.pid)
	assert.Equal(t, int32(5835), ps.ppid)
	assert.Equal(t, uint64(2248), ps.sizeKB)
	assert.Equal(t, uint64(1128), ps.rssKB)
	assert.Equal(t, "sleep", ps.fname)
	assert.Equal(t, "/usr/bin/sleep 300", ps.psargs)
	assert.Equal(t, int64(1797558969886), ps.createTimeMs())

	_, err = parseSunosPsinfo(make([]byte, 336)) // a 32-bit reader's psinfo32_t
	require.Error(t, err)
}

func TestParseSunosUsage(t *testing.T) {
	u, err := parseSunosUsage(readSunosFixture(t, "bash.usage"))
	require.NoError(t, err)
	assert.InDelta(t, 0.004996779, u.utime, 1e-12)
	assert.InDelta(t, 0.009372549, u.stime, 1e-12)
	assert.Equal(t, uint64(7), u.vctx)
	assert.Equal(t, uint64(0), u.ictx)

	_, err = parseSunosUsage(make([]byte, 256)) // a 32-bit reader's prusage32_t
	require.Error(t, err)
}

func TestSunosStatus(t *testing.T) {
	for sname, want := range map[byte]string{
		'O': Running, 'R': Running, 'S': Sleep, 'T': Stop, 'Z': Zombie, 'I': Idle, 'W': Wait,
	} {
		assert.Equal(t, want, sunosStatus(sname), string(sname))
	}
	assert.Equal(t, UnknownState, sunosStatus('?'))
}
