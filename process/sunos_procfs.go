// SPDX-License-Identifier: BSD-3-Clause
package process

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// The 64-bit layouts of psinfo_t and prusage_t from sys/procfs.h. procfs answers in the reader's
// data model, and Go builds only amd64 for illumos and Solaris, so these are the only layouts this
// package reads. Offsets checked with offsetof on OmniOS r151060, and against ps on Oracle Solaris
// 11.4 GA. The fields read here sit at the same offsets on both; Solaris's psinfo_t is 440 bytes
// rather than 416 because its trailing lwpsinfo_t (pr_lwp) is longer, so only the minimum size
// is checked.
const (
	sunosPsinfoSize = 416
	sunosUsageSize  = 504

	psinfoNlwp   = 4
	psinfoPid    = 8
	psinfoPpid   = 12
	psinfoUID    = 24
	psinfoEUID   = 28
	psinfoGID    = 32
	psinfoEGID   = 36
	psinfoSize   = 48  // size_t, Kbytes
	psinfoRssize = 56  // size_t, Kbytes
	psinfoStart  = 88  // timestruc_t
	psinfoFname  = 136 // char[PRFNSZ]
	psinfoPsargs = 152 // char[PRARGSZ]
	psinfoSname  = 288 + 26

	prfnsz  = 16
	prargsz = 80

	usageUtime = 72 // timestruc_t
	usageStime = 88
	usageMinf  = 328 // ulong_t
	usageMajf  = 336
	usageInblk = 352
	usageOublk = 360
	usageVctx  = 392
	usageIctx  = 400
)

// sunosPsinfo holds the psinfo_t fields this package reports.
type sunosPsinfo struct {
	nlwp, pid, ppid      int32
	uid, euid, gid, egid uint32
	sizeKB, rssKB        uint64
	startSec, startNsec  int64
	fname, psargs        string
	sname                byte // state of the representative lwp
}

func (p sunosPsinfo) createTimeMs() int64 {
	return p.startSec*1000 + p.startNsec/1e6
}

// sunosUsage holds the prusage_t fields this package reports.
type sunosUsage struct {
	utime, stime                         float64
	minf, majf, inblk, oublk, vctx, ictx uint64
}

var sunosLE = binary.LittleEndian // amd64

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func timestruc(b []byte, off int) float64 {
	return float64(int64(sunosLE.Uint64(b[off:]))) + float64(int64(sunosLE.Uint64(b[off+8:])))/1e9
}

func parseSunosPsinfo(b []byte) (sunosPsinfo, error) {
	if len(b) < sunosPsinfoSize {
		return sunosPsinfo{}, fmt.Errorf("psinfo is %d bytes, want %d", len(b), sunosPsinfoSize)
	}
	i32 := func(off int) int32 { return int32(sunosLE.Uint32(b[off:])) }
	return sunosPsinfo{
		nlwp:      i32(psinfoNlwp),
		pid:       i32(psinfoPid),
		ppid:      i32(psinfoPpid),
		uid:       sunosLE.Uint32(b[psinfoUID:]),
		euid:      sunosLE.Uint32(b[psinfoEUID:]),
		gid:       sunosLE.Uint32(b[psinfoGID:]),
		egid:      sunosLE.Uint32(b[psinfoEGID:]),
		sizeKB:    sunosLE.Uint64(b[psinfoSize:]),
		rssKB:     sunosLE.Uint64(b[psinfoRssize:]),
		startSec:  int64(sunosLE.Uint64(b[psinfoStart:])),
		startNsec: int64(sunosLE.Uint64(b[psinfoStart+8:])),
		fname:     cString(b[psinfoFname : psinfoFname+prfnsz]),
		psargs:    cString(b[psinfoPsargs : psinfoPsargs+prargsz]),
		sname:     b[psinfoSname],
	}, nil
}

func parseSunosUsage(b []byte) (sunosUsage, error) {
	if len(b) < sunosUsageSize {
		return sunosUsage{}, fmt.Errorf("usage is %d bytes, want %d", len(b), sunosUsageSize)
	}
	u64 := func(off int) uint64 { return sunosLE.Uint64(b[off:]) }
	return sunosUsage{
		utime: timestruc(b, usageUtime),
		stime: timestruc(b, usageStime),
		minf:  u64(usageMinf),
		majf:  u64(usageMajf),
		inblk: u64(usageInblk),
		oublk: u64(usageOublk),
		vctx:  u64(usageVctx),
		ictx:  u64(usageIctx),
	}, nil
}

// sunosStatus maps pr_sname to this package's states. O is on a CPU, R runnable, W waiting for a
// CPU cap, I being created.
func sunosStatus(sname byte) string {
	switch sname {
	case 'O', 'R':
		return Running
	case 'S':
		return Sleep
	case 'T':
		return Stop
	case 'Z':
		return Zombie
	case 'I':
		return Idle
	case 'W':
		return Wait
	}
	return UnknownState
}
