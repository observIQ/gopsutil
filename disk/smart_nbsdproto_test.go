// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Offsets printed by a C program against the NetBSD 11.1 amd64 headers
// (sys/ataio.h, sys/scsiio.h, sys/drvctlio.h, dev/ic/nvmeio.h).
func TestNetBSDLayouts(t *testing.T) {
	assert.Equal(t, uint64(3223867656), uint64(nbsdATAIOCCommand))
	assert.Equal(t, uint64(3229110529), uint64(bsdSCIOCCommand))
	assert.Equal(t, uint64(3223340159), uint64(nbsdDRVListDev))
	assert.Equal(t, uint64(3228069376), uint64(nbsdNVMePassthroughCmd))
}

func TestNetBSDAtareq(t *testing.T) {
	le := binary.LittleEndian
	b, err := nbsdEncodeAtareq(ataCmdSMARTReadData(), 0x1122334455, 512, 5000)
	require.NoError(t, err)
	require.Len(t, b, 40)
	assert.Equal(t, uint64(1|4), le.Uint64(b[0:]), "ATACMD_READ|ATACMD_READREG")
	assert.Equal(t, []byte{0xB0, 0xD0, 1, 0}, b[8:12], "command, features, sec_count, sec_num")
	assert.Equal(t, uint8(0), b[12], "head")
	assert.Equal(t, uint16(0xC24F), le.Uint16(b[14:]), "cylinder carries the SMART signature")
	assert.Equal(t, uint64(0x1122334455), le.Uint64(b[16:]))
	assert.Equal(t, uint64(512), le.Uint64(b[24:]))
	assert.Equal(t, uint32(5000), le.Uint32(b[32:]))

	b, err = nbsdEncodeAtareq(ataCmdSMARTReturnStatus(), 0, 0, 7000)
	require.NoError(t, err)
	assert.Equal(t, uint64(4), le.Uint64(b[0:]), "ATACMD_READREG only")

	_, err = nbsdEncodeAtareq(ataCmdReadLogExt(1), 0, 512, 5000)
	require.ErrorIs(t, err, ErrSMARTNotSupported, "atareq has no 48-bit registers")
	_, err = nbsdEncodeAtareq(ataCommand{Command: 0xCA}, 0, 0, 5000)
	require.ErrorIs(t, err, errSMARTCommandNotAllowed)

	// With ATACMD_READREG, wd(4) returns status in command, the error
	// register in error, and the LBA in sec_num, cylinder and head.
	b[8], b[10], b[11], b[12], b[36], b[37] = 0x50, 0xFF, 0x00, 0xA0, 0, 0
	le.PutUint16(b[14:], 0x2CF4)
	regs, err := nbsdDecodeAtareq(b, 0xB0)
	require.NoError(t, err)
	assert.Equal(t, ataRegisters{Status: 0x50, Count: 0xFF, LBA: 0x2CF400, Device: 0xA0}, regs)
	assert.Equal(t, SMARTHealthFailed, ataReturnStatus(regs))

	b[36], b[37] = 2, 0x04 // ATACMD_ERROR, ABRT
	_, err = nbsdDecodeAtareq(b, 0xB0)
	require.ErrorIs(t, err, ErrSMARTNotSupported)
	b[36] = 1 // ATACMD_TIMEOUT
	_, err = nbsdDecodeAtareq(b, 0xB0)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSMARTNotSupported)
}

func TestBSDScsireq(t *testing.T) {
	le := binary.LittleEndian
	cdb := scsiCDBLogSense(0x0D)
	b := bsdEncodeScsireq(cdb, 0xABCDEF, 1024, 3000)
	require.Len(t, b, 120)
	assert.Equal(t, uint64(1), le.Uint64(b[0:]), "SCCMD_READ")
	assert.Equal(t, uint64(3000), le.Uint64(b[8:]))
	assert.Equal(t, cdb, b[16:16+len(cdb)])
	assert.Equal(t, uint8(len(cdb)), b[32])
	assert.Equal(t, uint64(0xABCDEF), le.Uint64(b[40:]))
	assert.Equal(t, uint64(1024), le.Uint64(b[48:]))
	assert.Equal(t, uint8(48), b[112], "senselen")

	b = bsdEncodeScsireq(scsiCDBInquiry(false, 0, 96), 0, 0, 3000)
	assert.Equal(t, uint64(0), le.Uint64(b[0:]))

	res, err := bsdDecodeScsireq(b)
	require.NoError(t, err)
	assert.Equal(t, scsiResult{status: 0}, res)

	b[115], b[114], b[113] = 3, 2, 18 // SCCMD_SENSE, CHECK CONDITION
	copy(b[64:], []byte{0x70, 0, 0x05, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x20, 0})
	res, err = bsdDecodeScsireq(b)
	require.NoError(t, err)
	assert.Equal(t, uint8(2), res.status)
	assert.Len(t, res.sense, 18)
	require.ErrorIs(t, scsiResultErr(res), ErrSMARTNotSupported)

	b[115] = 1 // SCCMD_TIMEOUT
	_, err = bsdDecodeScsireq(b)
	require.Error(t, err)
}

func TestNetBSDDevList(t *testing.T) {
	le := binary.LittleEndian
	b := nbsdEncodeDevList("nvme0", 0x5000, 4)
	require.Len(t, b, 32)
	assert.Equal(t, "nvme0\x00", string(b[:6]))
	assert.Equal(t, uint64(0x5000), le.Uint64(b[16:]))
	assert.Equal(t, uint64(4), le.Uint64(b[24:]))

	names := make([]byte, 4*16)
	copy(names[0:], "ld0")
	copy(names[16:], "ld3")
	le.PutUint64(b[24:], 2)
	assert.Equal(t, []string{"ld0", "ld3"}, nbsdDecodeDevList(b, names))
	le.PutUint64(b[24:], 9) // more children than the buffer holds
	assert.Len(t, nbsdDecodeDevList(b, names), 4)
}

func TestNetBSDDiskList(t *testing.T) {
	assert.Equal(t, []nbsdDisk{
		{name: "ld0", kind: fbsdDiskNVMe},
		{name: "sd0", kind: fbsdDiskSCSI},
		{name: "wd0", kind: fbsdDiskATA},
		{name: "wd1", kind: fbsdDiskATA},
	}, nbsdDiskList("wd1 sd0 cd0 dk0 dk1 ld0 vnd0 wd0 raid0 cgd0 md0"))
}
