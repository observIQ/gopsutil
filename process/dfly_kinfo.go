// SPDX-License-Identifier: BSD-3-Clause

package process

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// DragonFly's struct kinfo_proc (sys/kinfo.h). DragonFly runs only on amd64,
// so one layout covers it. The offsets come from offsetof() on DragonFly 6.4.
const (
	sizeOfDragonFlyKinfoProc = 992

	dragonflyMaxGroups = 16 // NGROUPS
	dragonflyCommLen   = 17 // MAXCOMLEN+1

	dfkpPaddr     = 0
	dfkpStat      = 12
	dfkpStart     = 96 // struct timeval
	dfkpComm      = 112
	dfkpUID       = 132
	dfkpNgroups   = 136
	dfkpGroups    = 140
	dfkpRUID      = 204
	dfkpSvUID     = 208
	dfkpRGID      = 212
	dfkpSvGID     = 216
	dfkpPid       = 220
	dfkpPpid      = 224
	dfkpPgid      = 228
	dfkpTdev      = 280
	dfkpTpgid     = 284
	dfkpNthreads  = 296
	dfkpNice      = 300
	dfkpVMMapSize = 312 // bytes
	dfkpVMRssize  = 320 // pages
	dfkpRu        = 368 // struct rusage of the exited LWPs
	dfkpAuxFlags  = 656
	dfkpLWP       = 664 // struct kinfo_lwp, summed over the live LWPs

	// struct kinfo_lwp, from its start
	dfklFlags   = 8
	dfklStat    = 12
	dfklTDFlags = 20
	dfklUticks  = 40 // microseconds
	dfklSticks  = 48
	dfklSlptime = 76 // seconds
	dfklRu      = 96

	// struct rusage, from its start
	dfruUtime   = 0
	dfruStime   = 16
	dfruMinflt  = 64
	dfruMajflt  = 72
	dfruInblock = 88
	dfruOublock = 96
	dfruNvcsw   = 128
	dfruNivcsw  = 136
)

// DragonFly process and LWP states (sys/proc.h, sys/lwp.h) and the flags
// ps(1) reads to tell the kinds of sleep apart.
const (
	dragonflySIDL    = 1
	dragonflySACTIVE = 2
	dragonflySSTOP   = 3
	dragonflySZOMB   = 4
	dragonflySCORE   = 5

	dragonflyLSRUN   = 1
	dragonflyLSSTOP  = 2
	dragonflyLSSLEEP = 3

	dragonflyLWPSINTR = 0x8  // LWP_SINTR
	dragonflyTDFSINTR = 0x40 // TDF_SINTR
	dragonflyMaxSlp   = 20   // MAXSLP
	dragonflyKICtty   = 0x1  // KI_CTTY
)

// dragonflyKinfoProc holds the struct kinfo_proc fields gopsutil reports.
// The LWP fields describe the process's threads taken together.
type dragonflyKinfoProc struct {
	Paddr    uint64
	Stat     int32
	LWPStat  int32
	LWPFlags int32
	TDFlags  int32
	Slptime  uint32
	AuxFlags int32

	Pid, Ppid, Pgid, Tpgid        int32
	Comm                          string
	UID, RUID, SvUID, RGID, SvGID uint32
	Groups                        []uint32
	Tdev                          uint32
	Nthreads, Nice                int32
	VMMapSize                     uint64
	VMRssize                      int64
	StartSec, StartUsec           int64

	// Totals as getrusage(2) reports them: the exited LWPs' kp_ru plus the
	// live LWPs' tick counts and kl_ru.
	UserUsec, SystemUsec uint64
	Minflt, Majflt       uint64
	Inblock, Oublock     uint64
	Nvcsw, Nivcsw        uint64
}

// parseDragonFlyKinfoProcs decodes a kern.proc buffer of struct kinfo_proc
// records, one per process.
func parseDragonFlyKinfoProcs(buf []byte, order binary.ByteOrder) ([]dragonflyKinfoProc, error) {
	if len(buf)%sizeOfDragonFlyKinfoProc != 0 {
		return nil, fmt.Errorf("kern.proc: %d bytes is not a whole number of %d-byte records", len(buf), sizeOfDragonFlyKinfoProc)
	}
	ret := make([]dragonflyKinfoProc, 0, len(buf)/sizeOfDragonFlyKinfoProc)
	for off := 0; off < len(buf); off += sizeOfDragonFlyKinfoProc {
		ret = append(ret, decodeDragonFlyKinfoProc(buf[off:off+sizeOfDragonFlyKinfoProc], order))
	}
	return ret, nil
}

func decodeDragonFlyKinfoProc(rec []byte, order binary.ByteOrder) dragonflyKinfoProc {
	i32 := func(off int) int32 { return int32(order.Uint32(rec[off:])) }
	u32 := func(off int) uint32 { return order.Uint32(rec[off:]) }
	u64 := func(off int) uint64 { return order.Uint64(rec[off:]) }
	usec := func(off int) uint64 { return u64(off)*1e6 + u64(off+8) }
	ru := func(field int) uint64 { return u64(dfkpRu+field) + u64(dfkpLWP+dfklRu+field) }

	ngroups := int(int16(order.Uint16(rec[dfkpNgroups:])))
	ngroups = max(0, min(ngroups, dragonflyMaxGroups))
	groups := make([]uint32, ngroups)
	for i := range groups {
		groups[i] = u32(dfkpGroups + 4*i)
	}

	comm := rec[dfkpComm : dfkpComm+dragonflyCommLen]
	if n := bytes.IndexByte(comm, 0); n >= 0 {
		comm = comm[:n]
	}

	lwp := dfkpLWP
	return dragonflyKinfoProc{
		Paddr:    u64(dfkpPaddr),
		Stat:     i32(dfkpStat),
		LWPStat:  i32(lwp + dfklStat),
		LWPFlags: i32(lwp + dfklFlags),
		TDFlags:  i32(lwp + dfklTDFlags),
		Slptime:  u32(lwp + dfklSlptime),
		AuxFlags: i32(dfkpAuxFlags),

		Pid:       i32(dfkpPid),
		Ppid:      i32(dfkpPpid),
		Pgid:      i32(dfkpPgid),
		Tpgid:     i32(dfkpTpgid),
		Comm:      string(comm),
		UID:       u32(dfkpUID),
		RUID:      u32(dfkpRUID),
		SvUID:     u32(dfkpSvUID),
		RGID:      u32(dfkpRGID),
		SvGID:     u32(dfkpSvGID),
		Groups:    groups,
		Tdev:      u32(dfkpTdev),
		Nthreads:  i32(dfkpNthreads),
		Nice:      i32(dfkpNice),
		VMMapSize: u64(dfkpVMMapSize),
		VMRssize:  int64(u64(dfkpVMRssize)),
		StartSec:  int64(u64(dfkpStart)),
		StartUsec: int64(u64(dfkpStart + 8)),

		UserUsec:   usec(dfkpRu+dfruUtime) + u64(lwp+dfklUticks),
		SystemUsec: usec(dfkpRu+dfruStime) + u64(lwp+dfklSticks),
		Minflt:     ru(dfruMinflt),
		Majflt:     ru(dfruMajflt),
		Inblock:    ru(dfruInblock),
		Oublock:    ru(dfruOublock),
		Nvcsw:      ru(dfruNvcsw),
		Nivcsw:     ru(dfruNivcsw),
	}
}

// status maps a process to a gopsutil status the way ps(1) picks its state
// letter (bin/ps/print.c).
func (k dragonflyKinfoProc) status() string {
	switch k.Stat {
	case dragonflySSTOP:
		return Stop
	case dragonflySZOMB:
		return Zombie
	case dragonflySIDL:
		return Idle
	case dragonflySACTIVE:
	default:
		return UnknownState
	}
	switch k.LWPStat {
	case dragonflyLSRUN:
		return Running
	case dragonflyLSSTOP:
		return Stop
	case dragonflyLSSLEEP:
		switch {
		case k.LWPFlags&dragonflyLWPSINTR != 0:
			if k.Slptime >= dragonflyMaxSlp {
				return Idle
			}
			return Sleep
		case k.TDFlags&dragonflyTDFSINTR != 0:
			return Sleep
		default:
			return Blocked
		}
	default:
		return UnknownState
	}
}

// foreground reports whether the process is in the foreground process group
// of its controlling terminal, the test ps(1) uses for "+".
func (k dragonflyKinfoProc) foreground() bool {
	return k.AuxFlags&dragonflyKICtty != 0 && k.Pgid == k.Tpgid
}

// countDragonFlyFDs counts one process's descriptors in a kern.file buffer of
// struct kinfo_file records (sys/kinfo.h), which covers every process.
func countDragonFlyFDs(buf []byte, order binary.ByteOrder, pid int32) (int32, error) {
	const size, pidOff, fdOff = 72, 8, 16
	if len(buf)%size != 0 {
		return 0, fmt.Errorf("kern.file: %d bytes is not a whole number of %d-byte records", len(buf), size)
	}
	var n int32
	for off := 0; off < len(buf); off += size {
		if int32(order.Uint32(buf[off+pidOff:])) == pid && int32(order.Uint32(buf[off+fdOff:])) >= 0 {
			n++
		}
	}
	return n, nil
}
