// SPDX-License-Identifier: BSD-3-Clause

package process

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// NetBSD's struct kinfo_proc2 (sys/sysctl.h) uses fixed-width fields, so its
// size and field offsets are the same on every arch. The offsets below come
// from offsetof() on NetBSD 10.2 and 11.1.
const (
	sizeOfKinfoProc2 = 680

	kinfoProc2MaxGroups = 16 // KI_NGROUPS
	kinfoProc2CommLen   = 24 // KI_MAXCOMLEN
)

// NetBSD process and LWP states (sys/proc.h, sys/lwp.h).
const (
	netbsdLSIDL       = 1
	netbsdLSRUN       = 2
	netbsdLSSLEEP     = 3
	netbsdLSSTOP      = 4
	netbsdLSZOMB      = 5
	netbsdSDEAD       = 6
	netbsdLSONPROC    = 7
	netbsdLSSUSPENDED = 8
)

// kinfoProc2 holds the struct kinfo_proc2 fields gopsutil reports.
type kinfoProc2 struct {
	Eflag    int32
	Flag     int32
	Pid      int32
	Ppid     int32
	Sid      int32
	Pgid     int32
	Tpgid    int32
	UID      uint32
	RUID     uint32
	GID      uint32
	RGID     uint32
	Groups   []uint32
	Tdev     uint32
	Stat     int8
	Nice     uint8
	Comm     string
	VMRssize int32
	VMTsize  int32
	VMDsize  int32
	VMSsize  int32
	Uvalid   int64

	UstartSec  uint32
	UstartUsec uint32
	UutimeSec  uint32
	UutimeUsec uint32
	UstimeSec  uint32
	UstimeUsec uint32

	UruMinflt  uint64
	UruMajflt  uint64
	UruInblock uint64
	UruOublock uint64
	UruNvcsw   uint64
	UruNivcsw  uint64

	Nlwps    uint64
	Realstat uint64
	SvUID    uint32
	SvGID    uint32
	VMVsize  int64
	VMMsize  int64
}

// parseKinfoProc2 decodes one struct kinfo_proc2 record.
func parseKinfoProc2(buf []byte, order binary.ByteOrder) (kinfoProc2, error) {
	if len(buf) != sizeOfKinfoProc2 {
		return kinfoProc2{}, fmt.Errorf("kinfo_proc2: got %d bytes, want %d", len(buf), sizeOfKinfoProc2)
	}
	i32 := func(off int) int32 { return int32(order.Uint32(buf[off:])) }
	u32 := func(off int) uint32 { return order.Uint32(buf[off:]) }
	u64 := func(off int) uint64 { return order.Uint64(buf[off:]) }

	ngroups := int(int16(order.Uint16(buf[216:])))
	ngroups = max(0, min(ngroups, kinfoProc2MaxGroups))
	groups := make([]uint32, ngroups)
	for i := range groups {
		groups[i] = u32(152 + 4*i)
	}

	comm := buf[368 : 368+kinfoProc2CommLen]
	if n := bytes.IndexByte(comm, 0); n >= 0 {
		comm = comm[:n]
	}

	return kinfoProc2{
		Eflag:    i32(104),
		Flag:     i32(112),
		Pid:      i32(116),
		Ppid:     i32(120),
		Sid:      i32(124),
		Pgid:     i32(128),
		Tpgid:    i32(132),
		UID:      u32(136),
		RUID:     u32(140),
		GID:      u32(144),
		RGID:     u32(148),
		Groups:   groups,
		Tdev:     u32(220),
		Stat:     int8(buf[360]),
		Nice:     buf[363],
		Comm:     string(comm),
		VMRssize: i32(432),
		VMTsize:  i32(436),
		VMDsize:  i32(440),
		VMSsize:  i32(444),
		Uvalid:   int64(u64(448)),

		UstartSec:  u32(456),
		UstartUsec: u32(460),
		UutimeSec:  u32(464),
		UutimeUsec: u32(468),
		UstimeSec:  u32(472),
		UstimeUsec: u32(476),

		UruMinflt:  u64(512),
		UruMajflt:  u64(520),
		UruInblock: u64(536),
		UruOublock: u64(544),
		UruNvcsw:   u64(576),
		UruNivcsw:  u64(584),

		Nlwps:    u64(616),
		Realstat: u64(632),
		SvUID:    u32(640),
		SvGID:    u32(644),
		VMVsize:  int64(u64(664)),
		VMMsize:  int64(u64(672)),
	}, nil
}

// netbsdStatus maps a kinfo_proc2 record to a gopsutil process status. For a
// live process p_stat holds the state of its most active LWP, so a zombie is
// recognized from the process state in p_realstat, as ps(1) does.
func netbsdStatus(k kinfoProc2) string {
	if k.Realstat == netbsdLSZOMB || k.Realstat == netbsdSDEAD {
		return Zombie
	}
	switch k.Stat {
	case netbsdLSIDL:
		return Idle
	case netbsdLSRUN, netbsdLSONPROC:
		return Running
	case netbsdLSSLEEP:
		return Sleep
	case netbsdLSSTOP, netbsdLSSUSPENDED:
		return Stop
	case netbsdLSZOMB:
		return Zombie
	default:
		return UnknownState
	}
}
