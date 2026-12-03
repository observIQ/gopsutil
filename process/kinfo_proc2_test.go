// SPDX-License-Identifier: BSD-3-Clause

package process

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kinfoProc2Record builds a struct kinfo_proc2 with known values. The offsets
// are offsetof() output from NetBSD 10.2 and 11.1 (amd64), kept separate from
// the parser's own so a typo in one does not hide a typo in the other.
func kinfoProc2Record(order binary.ByteOrder) []byte {
	b := make([]byte, 680)
	u32 := func(off int, v uint32) { order.PutUint32(b[off:], v) }
	u64 := func(off int, v uint64) { order.PutUint64(b[off:], v) }
	u32(104, 0x03)              // p_eflag
	u32(112, 0x4000)            // p_flag
	u32(116, 4242)              // p_pid
	u32(120, 1)                 // p_ppid
	u32(124, 4200)              // p_sid
	u32(128, 4240)              // p__pgid
	u32(132, 4240)              // p_tpgid
	u32(136, 1001)              // p_uid
	u32(140, 1000)              // p_ruid
	u32(144, 101)               // p_gid
	u32(148, 100)               // p_rgid
	u32(152, 100)               // p_groups[0]
	u32(156, 0)                 // p_groups[1]
	u32(160, 5)                 // p_groups[2]
	u32(164, 999)               // p_groups[3], past p_ngroups
	order.PutUint16(b[216:], 3) // p_ngroups
	u32(220, 0x0500)            // p_tdev
	b[360] = 3                  // p_stat: LSSLEEP
	b[363] = 25                 // p_nice: NZERO+5
	copy(b[368:], "sshd-session")
	u32(432, 300)        // p_vm_rssize
	u32(436, 40)         // p_vm_tsize
	u32(440, 50)         // p_vm_dsize
	u32(444, 60)         // p_vm_ssize
	u64(448, 1)          // p_uvalid
	u32(456, 1796313063) // p_ustart_sec
	u32(460, 123456)     // p_ustart_usec
	u32(464, 12)         // p_uutime_sec
	u32(468, 500000)     // p_uutime_usec
	u32(472, 3)          // p_ustime_sec
	u32(476, 250000)     // p_ustime_usec
	u64(512, 7000)       // p_uru_minflt
	u64(520, 12)         // p_uru_majflt
	u64(536, 33)         // p_uru_inblock
	u64(544, 44)         // p_uru_oublock
	u64(576, 900)        // p_uru_nvcsw
	u64(584, 80)         // p_uru_nivcsw
	u64(616, 4)          // p_nlwps
	u64(632, 2)          // p_realstat: SACTIVE
	u32(640, 1002)       // p_svuid
	u32(644, 102)        // p_svgid
	u64(664, 5000)       // p_vm_vsize
	u64(672, 4500)       // p_vm_msize
	return b
}

func TestParseKinfoProc2(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		t.Run(order.String(), func(t *testing.T) {
			k, err := parseKinfoProc2(kinfoProc2Record(order), order)
			require.NoError(t, err)
			assert.Equal(t, kinfoProc2{
				Eflag: 0x03, Flag: 0x4000, Pid: 4242, Ppid: 1, Sid: 4200, Pgid: 4240, Tpgid: 4240,
				UID: 1001, RUID: 1000, GID: 101, RGID: 100, Groups: []uint32{100, 0, 5},
				Tdev: 0x0500, Stat: 3, Nice: 25, Comm: "sshd-session",
				VMRssize: 300, VMTsize: 40, VMDsize: 50, VMSsize: 60, Uvalid: 1,
				UstartSec: 1796313063, UstartUsec: 123456,
				UutimeSec: 12, UutimeUsec: 500000, UstimeSec: 3, UstimeUsec: 250000,
				UruMinflt: 7000, UruMajflt: 12, UruInblock: 33, UruOublock: 44,
				UruNvcsw: 900, UruNivcsw: 80, Nlwps: 4, Realstat: 2,
				SvUID: 1002, SvGID: 102, VMVsize: 5000, VMMsize: 4500,
			}, k)
		})
	}
}

func TestParseKinfoProc2Malformed(t *testing.T) {
	order := binary.LittleEndian
	_, err := parseKinfoProc2(kinfoProc2Record(order)[:679], order)
	require.Error(t, err, "short record")

	full := kinfoProc2Record(order)
	copy(full[368:368+24], "abcdefghijklmnopqrstuvwx") // no NUL in p_comm
	order.PutUint16(full[216:], 0xffff)                // p_ngroups -1
	k, err := parseKinfoProc2(full, order)
	require.NoError(t, err)
	assert.Equal(t, "abcdefghijklmnopqrstuvwx", k.Comm)
	assert.Empty(t, k.Groups)

	order.PutUint16(full[216:], 40) // p_ngroups past KI_NGROUPS
	k, err = parseKinfoProc2(full, order)
	require.NoError(t, err)
	assert.Len(t, k.Groups, 16)
}

func TestNetBSDStatus(t *testing.T) {
	for _, tc := range []struct {
		stat     int8
		realstat uint64
		want     string
	}{
		{1, 1, Idle},
		{2, 2, Running},
		{7, 2, Running},
		{3, 2, Sleep},
		{4, 4, Stop},
		{8, 2, Stop},
		{5, 5, Zombie},
		{3, 5, Zombie}, // the process is a zombie whatever its last LWP's state
		{3, 6, Zombie},
		{0, 2, UnknownState},
	} {
		assert.Equal(t, tc.want, netbsdStatus(kinfoProc2{Stat: tc.stat, Realstat: tc.realstat}), "p_stat %d p_realstat %d", tc.stat, tc.realstat)
	}
}

func TestCountFixedKinfoFileFDsNetBSD(t *testing.T) {
	// NetBSD 10.2 and 11.1: sizeof(struct kinfo_file) is 120 and ki_fd is at 108.
	buf := fixedKinfoFiles(binary.LittleEndian, 120, 108, 0, 1, 2, 5)
	got, err := countFixedKinfoFileFDs(buf, binary.LittleEndian, sizeOfNetBSDKinfoFile, netBSDKinfoFileFDOffset)
	require.NoError(t, err)
	assert.Equal(t, int32(4), got)
}
