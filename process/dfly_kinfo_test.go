// SPDX-License-Identifier: BSD-3-Clause

package process

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixture is kern.proc.all from DragonFly 6.4 (amd64), taken a moment
// before ps -axo pid,ppid,uid,ruid,svuid,rgid,svgid,state,nlwp,nice,rss,vsz,
// minflt,nvcsw,lstart. The values below come from that ps output, except
// where noted.
func dragonflyFixtureProcs(t *testing.T) map[int32]dragonflyKinfoProc {
	t.Helper()
	buf, err := os.ReadFile(filepath.Join("testdata", "dragonfly", "6.4-amd64", "kern.proc.all"))
	require.NoError(t, err)
	ks, err := parseDragonFlyKinfoProcs(buf, binary.LittleEndian)
	require.NoError(t, err)
	require.Len(t, ks, 19)
	ret := map[int32]dragonflyKinfoProc{}
	for i := range ks {
		ret[ks[i].Pid] = ks[i]
	}
	return ret
}

func TestParseDragonFlyKinfoProc(t *testing.T) {
	procs := dragonflyFixtureProcs(t)

	initProc := procs[1]
	assert.Equal(t, int32(0), initProc.Ppid)
	assert.Equal(t, "init", initProc.Comm)
	assert.Equal(t, uint32(0), initProc.UID)
	assert.Equal(t, int32(1), initProc.Nthreads)
	assert.Equal(t, int32(0), initProc.Nice)
	assert.Equal(t, int64(157), initProc.VMRssize, "628 kB RSS in 4 kB pages")
	assert.Equal(t, uint64(1792*1024), initProc.VMMapSize)
	assert.Equal(t, uint64(91), initProc.Minflt)
	assert.Equal(t, uint64(36), initProc.Nvcsw)
	assert.Equal(t, uint64(14), initProc.Inblock)
	// Thu Dec 3 22:03:22 2026 UTC
	assert.Equal(t, int64(1796335402), initProc.StartSec)
	assert.Equal(t, Sleep, initProc.status())
	// ps shows 0:00.02 of CPU time.
	assert.InDelta(t, 0.02, float64(initProc.UserUsec+initProc.SystemUsec)/1e6, 0.005)

	dhcpcd := procs[289]
	assert.Equal(t, uint32(77), dhcpcd.UID)
	assert.Equal(t, uint32(77), dhcpcd.RUID)
	assert.Equal(t, uint32(77), dhcpcd.SvUID)
	assert.Equal(t, uint32(77), dhcpcd.RGID)
	assert.Equal(t, uint32(77), dhcpcd.SvGID)
	assert.Equal(t, Idle, dhcpcd.status(), "ps shows I: asleep for 20 seconds or more")

	// hammer2 has exited threads, whose counts the kernel keeps in kp_ru. ps
	// shows only the live threads' 301 faults and 1069 switches; getrusage(2)
	// adds kp_ru's 125 and 5, and so does the decoder.
	hammer2 := procs[73]
	assert.Equal(t, int32(8), hammer2.Nthreads)
	assert.Equal(t, uint64(301+125), hammer2.Minflt)
	assert.Equal(t, uint64(1069+5), hammer2.Nvcsw)

	sleep := procs[1196]
	assert.Equal(t, "sleep", sleep.Comm)
	assert.Equal(t, int32(5), sleep.Nice)
	assert.Equal(t, int32(1), sleep.Ppid)
	assert.Equal(t, uint32(1002), sleep.UID)
	assert.Len(t, sleep.Groups, 2)
	assert.Equal(t, uint32(1002), sleep.Groups[0], "the effective gid")
	assert.Equal(t, Sleep, sleep.status())

	privsep := procs[1190]
	assert.Equal(t, uint32(0), privsep.UID)
	assert.Equal(t, uint32(1002), privsep.RGID)
	assert.Equal(t, uint32(1002), privsep.SvGID)

	// The sysctl process that took the snapshot was running (not in ps).
	assert.Equal(t, Running, procs[1198].status())

	// ps shows D: an uninterruptible wait.
	swapper := procs[0]
	assert.Equal(t, int32(-1), swapper.Ppid)
	assert.Equal(t, Blocked, swapper.status())

	getty := procs[796]
	assert.Equal(t, uint32(0x1900), getty.Tdev, "ttyd0")
	assert.True(t, getty.foreground(), "ps shows +")
	assert.False(t, sleep.foreground())
}

func TestDragonFlyStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		k    dragonflyKinfoProc
		want string
	}{
		{"stopped", dragonflyKinfoProc{Stat: dragonflySSTOP}, Stop},
		{"zombie", dragonflyKinfoProc{Stat: dragonflySZOMB}, Zombie},
		{"new", dragonflyKinfoProc{Stat: dragonflySIDL}, Idle},
		{"dumping core", dragonflyKinfoProc{Stat: dragonflySCORE}, UnknownState},
		{"running", dragonflyKinfoProc{Stat: dragonflySACTIVE, LWPStat: dragonflyLSRUN}, Running},
		{"stopped thread", dragonflyKinfoProc{Stat: dragonflySACTIVE, LWPStat: dragonflyLSSTOP}, Stop},
		{"short sleep", dragonflyKinfoProc{Stat: dragonflySACTIVE, LWPStat: dragonflyLSSLEEP, LWPFlags: dragonflyLWPSINTR, Slptime: 19}, Sleep},
		{"long sleep", dragonflyKinfoProc{Stat: dragonflySACTIVE, LWPStat: dragonflyLSSLEEP, LWPFlags: dragonflyLWPSINTR, Slptime: 20}, Idle},
		{"interruptible lwkt wait", dragonflyKinfoProc{Stat: dragonflySACTIVE, LWPStat: dragonflyLSSLEEP, TDFlags: dragonflyTDFSINTR}, Sleep},
		{"uninterruptible wait", dragonflyKinfoProc{Stat: dragonflySACTIVE, LWPStat: dragonflyLSSLEEP}, Blocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.k.status())
		})
	}
}

func TestParseDragonFlyKinfoProcMalformed(t *testing.T) {
	buf, err := os.ReadFile(filepath.Join("testdata", "dragonfly", "6.4-amd64", "kern.proc.all"))
	require.NoError(t, err)
	_, err = parseDragonFlyKinfoProcs(buf[:len(buf)-1], binary.LittleEndian)
	require.Error(t, err, "partial record")

	ks, err := parseDragonFlyKinfoProcs(nil, binary.LittleEndian)
	require.NoError(t, err)
	assert.Empty(t, ks)
}

func TestCountDragonFlyFDs(t *testing.T) {
	rec := func(pid, fd int32) []byte {
		b := make([]byte, 72)
		binary.LittleEndian.PutUint64(b, 72)
		binary.LittleEndian.PutUint32(b[8:], uint32(pid))
		binary.LittleEndian.PutUint32(b[16:], uint32(fd))
		return b
	}
	var buf []byte
	for _, r := range [][2]int32{{42, 0}, {42, 1}, {7, 0}, {42, 5}, {42, -1}} {
		buf = append(buf, rec(r[0], r[1])...)
	}
	n, err := countDragonFlyFDs(buf, binary.LittleEndian, 42)
	require.NoError(t, err)
	assert.Equal(t, int32(3), n)

	_, err = countDragonFlyFDs(buf[:len(buf)-1], binary.LittleEndian, 42)
	require.Error(t, err)
}
