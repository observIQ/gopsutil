// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Expected values were printed by a C program compiled against the
// FreeBSD 15.2 headers (cam/cam_ccb.h, dev/nvme/nvme.h) on amd64 and with
// -m32. See the build notes in the SMART plan.
func TestFreeBSDLayouts(t *testing.T) {
	assert.Equal(t, 1248, fbsdLayoutAMD64.ccbSize)
	assert.Equal(t, uint64(3303021058), fbsdLayoutAMD64.camIOCommand)
	assert.Equal(t, uint64(3303021059), fbsdLayoutAMD64.camGetPassthru)
	assert.Equal(t, uint64(3228069376), fbsdLayoutAMD64.nvmePassthroughCmd)
	assert.Equal(t, 104, fbsdLayoutAMD64.nvmePTSize)
	assert.Equal(t, 1160, fbsdLayout386.ccbSize)
	assert.Equal(t, uint64(3297253890), fbsdLayout386.camIOCommand)
	assert.Equal(t, uint64(3297253891), fbsdLayout386.camGetPassthru)
	assert.Equal(t, uint64(3227545088), fbsdLayout386.nvmePassthroughCmd)
	assert.Equal(t, 96, fbsdLayout386.nvmePTSize)
	assert.EqualValues(t, uint64(1090809346), fbsdNVMeGetNSID)
	// armv7: 32-bit pointers with 8-byte aligned 64-bit fields, from the
	// 15.2 armv7 headers compiled for armv7-unknown-freebsd15.2-gnueabihf.
	assert.Equal(t, 1168, fbsdLayoutARM.ccbSize)
	assert.Equal(t, uint64(3297778178), fbsdLayoutARM.camIOCommand)
	assert.Equal(t, uint64(3297778179), fbsdLayoutARM.camGetPassthru)
	assert.Equal(t, uint64(3227545088), fbsdLayoutARM.nvmePassthroughCmd)
	assert.Equal(t, 408, fbsdLayoutARM.csioCDBIO)
	assert.Equal(t, 132, fbsdLayoutARM.ataioCmd)
	assert.Equal(t, 128, fbsdLayoutARM.cgdlPeriphName)
	assert.Equal(t, fbsdSSDFullSize, fbsdLayoutAMD64.senseSize)
	assert.Equal(t, fbsdSSDFullSize, fbsdLayout386.senseSize)
	assert.Equal(t, fbsdSSDFullSize, fbsdLayoutARM.senseSize)

	// DragonFly 6.4 amd64, printed from bus/cam/cam_ccb.h. It has no
	// XPT_ATA_IO, and its scsi_sense_data is 32 bytes.
	d := fbsdLayoutDragonFly
	assert.Equal(t, 720, d.ccbSize)
	assert.Equal(t, uint64(3268416770), d.camIOCommand)
	assert.Equal(t, uint64(3268416771), d.camGetPassthru)
	assert.Equal(t, []int{80, 84, 108, 64, 144}, []int{d.funcCode, d.status, d.flags, d.retryCount, d.timeout})
	assert.Equal(t, []int{224, 232, 236, 268, 269, 272, 273, 280, 306},
		[]int{d.csioDataPtr, d.csioDxferLen, d.csioSenseData, d.csioSenseLen, d.csioCDBLen, d.csioSCSIStatus, d.csioSenseResid, d.csioCDBIO, d.csioTagAction})
	assert.Equal(t, []int{208, 224}, []int{d.cgdlPeriphName, d.cgdlUnitNumber})
	assert.Equal(t, 32, d.senseSize)
}

func TestDragonFlySCSIIO(t *testing.T) {
	l := fbsdLayoutDragonFly
	b := l.encodeSCSIIO(scsiCDBLogSense(0x2F), 0x1000, 64, 100)
	require.Len(t, b, 720)
	assert.Equal(t, uint8(32), b[l.csioSenseLen])
	binary.LittleEndian.PutUint32(b[l.status:], 0x0C|0x80)
	b[l.csioSCSIStatus] = 2
	b[l.csioSenseResid] = 14
	_, res := l.decodeSCSIIO(b)
	assert.Len(t, res.sense, 18)
}

// NVMEIOCGETLOG (DragonFly sys/dev/disk/nvme/nvme_ioctl.h): lid, a pad
// byte, a 16-bit status code, ret_size and beg_offset, then a 4096-byte
// data union.
func TestDragonFlyGetLog(t *testing.T) {
	assert.Equal(t, uint64(0xC0000000|4108<<16|'O'<<8), uint64(dflyNVMeIOCGetLog))
	b, err := dflyEncodeGetLog(nvmeCmdGetHealthLog(), 512)
	require.NoError(t, err)
	require.Len(t, b, 4108)
	assert.Equal(t, uint8(2), b[0])
	assert.Equal(t, uint32(512), binary.LittleEndian.Uint32(b[4:]))
	_, err = dflyEncodeGetLog(nvmeCmdIdentifyController(), 4096)
	require.ErrorIs(t, err, ErrSMARTNotSupported, "the ioctl only reads log pages")

	b[12], b[12+511] = 0xAA, 0xBB
	data := make([]byte, 512)
	require.NoError(t, dflyDecodeGetLog(b, data))
	assert.Equal(t, byte(0xAA), data[0])
	assert.Equal(t, byte(0xBB), data[511])
	binary.LittleEndian.PutUint16(b[2:], 2) // invalid field
	require.ErrorIs(t, dflyDecodeGetLog(b, data), ErrSMARTNotSupported)
}

func TestFreeBSDSCSIIO(t *testing.T) {
	le := binary.LittleEndian
	for _, l := range []fbsdCCBLayout{fbsdLayoutAMD64, fbsdLayout386, fbsdLayoutARM} {
		cdb := scsiCDBLogSense(0x2F)
		b := l.encodeSCSIIO(cdb, 0x1122334455, 1024, 5000)
		require.Len(t, b, l.ccbSize)
		assert.Equal(t, uint32(0x901), le.Uint32(b[l.funcCode:]), "XPT_SCSI_IO")
		assert.Equal(t, uint32(0x40|0x400), le.Uint32(b[l.flags:]), "CAM_DIR_IN|CAM_DEV_QFRZDIS")
		assert.Equal(t, uint32(5000), le.Uint32(b[l.timeout:]))
		assert.Equal(t, uint32(1024), le.Uint32(b[l.csioDxferLen:]))
		if l.ptrSize == 8 {
			assert.Equal(t, uint64(0x1122334455), le.Uint64(b[l.csioDataPtr:]))
		} else {
			assert.Equal(t, uint32(0x22334455), le.Uint32(b[l.csioDataPtr:]))
		}
		assert.Equal(t, uint8(len(cdb)), b[l.csioCDBLen])
		assert.Equal(t, cdb, b[l.csioCDBIO:l.csioCDBIO+len(cdb)])
		assert.Equal(t, uint8(fbsdSSDFullSize), b[l.csioSenseLen])
		assert.Equal(t, uint8(0x20), b[l.csioTagAction], "MSG_SIMPLE_Q_TAG")

		b = l.encodeSCSIIO(scsiCDBInquiry(false, 0, 96), 0, 0, 1000)
		assert.Equal(t, uint32(0xC0|0x400), le.Uint32(b[l.flags:]), "CAM_DIR_NONE")

		// Completed with a CHECK CONDITION and autosense.
		le.PutUint32(b[l.status:], 0x0C|0x80)
		b[l.csioSCSIStatus] = 0x02
		b[l.csioSenseResid] = fbsdSSDFullSize - 8
		copy(b[l.csioSenseData:], []byte{0x72, 0x05, 0x24, 0, 0, 0, 0, 0})
		st, res := l.decodeSCSIIO(b)
		assert.Equal(t, uint32(0x0C|0x80), st)
		assert.Equal(t, scsiResult{status: 2, sense: []byte{0x72, 0x05, 0x24, 0, 0, 0, 0, 0}}, res)
		require.ErrorIs(t, fbsdSCSIResultErr(st, res), ErrSMARTNotSupported)

		le.PutUint32(b[l.status:], 0x01)
		st, res = l.decodeSCSIIO(b)
		require.NoError(t, fbsdSCSIResultErr(st, res))
		assert.Equal(t, uint8(0), res.status)

		le.PutUint32(b[l.status:], 0x06) // CAM_REQ_INVALID
		st, res = l.decodeSCSIIO(b)
		require.ErrorIs(t, fbsdSCSIResultErr(st, res), ErrSMARTNotSupported)
		le.PutUint32(b[l.status:], 0x03) // CAM_REQ_CMP_ERR
		st, res = l.decodeSCSIIO(b)
		err := fbsdSCSIResultErr(st, res)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrSMARTNotSupported)
	}
}

func TestFreeBSDATAIO(t *testing.T) {
	le := binary.LittleEndian
	for _, l := range []fbsdCCBLayout{fbsdLayoutAMD64, fbsdLayout386, fbsdLayoutARM} {
		b := l.encodeATAIO(ataCmdReadLogExt(5), 0xABCD, 512, 3000)
		require.Len(t, b, l.ccbSize)
		assert.Equal(t, uint32(0x918), le.Uint32(b[l.funcCode:]), "XPT_ATA_IO")
		assert.Equal(t, uint32(0x40|0x400), le.Uint32(b[l.flags:]))
		c := b[l.ataioCmd:]
		assert.Equal(t, uint8(0x01|0x08), c[0], "CAM_ATAIO_48BIT|CAM_ATAIO_NEEDRESULT")
		assert.Equal(t, []byte{0x2F, 0, 0x04, 0x05, 0, 0x40, 0, 0, 0, 0, 1, 0}, c[1:13])
		assert.Equal(t, uint32(512), le.Uint32(b[l.ataioDxferLen:]))

		b = l.encodeATAIO(ataCmdSMARTReturnStatus(), 0, 0, 3000)
		assert.Equal(t, uint32(0xC0|0x400), le.Uint32(b[l.flags:]))
		c = b[l.ataioCmd:]
		assert.Equal(t, uint8(0x08), c[0])
		assert.Equal(t, []byte{0xB0, 0xDA, 0, 0x4F, 0xC2, 0}, c[1:7])

		le.PutUint32(b[l.status:], 0x01)
		r := b[l.ataioRes:]
		r[1], r[2], r[3], r[4], r[5], r[6], r[10] = 0x50, 0, 0x00, 0xF4, 0x2C, 0xA0, 0xFF
		st, regs := l.decodeATAIO(b)
		assert.Equal(t, uint32(1), st)
		assert.Equal(t, ataRegisters{Status: 0x50, LBA: 0x2CF400, Device: 0xA0, Count: 0xFF}, regs)
		require.NoError(t, fbsdATAResultErr(st, regs, 0xB0))

		le.PutUint32(b[l.status:], 0x1C) // CAM_ATA_STATUS_ERROR
		r[1], r[2] = 0x51, 0x04
		st, regs = l.decodeATAIO(b)
		require.ErrorIs(t, fbsdATAResultErr(st, regs, 0xB0), ErrSMARTNotSupported)
	}
}

func TestFreeBSDGetPassthru(t *testing.T) {
	le := binary.LittleEndian
	for _, l := range []fbsdCCBLayout{fbsdLayoutAMD64, fbsdLayout386, fbsdLayoutARM} {
		b, err := l.encodeGetPassthru("ada12")
		require.NoError(t, err)
		assert.Equal(t, uint32(3), le.Uint32(b[l.funcCode:]), "XPT_GDEVLIST")
		assert.Equal(t, "ada\x00", string(b[l.cgdlPeriphName:l.cgdlPeriphName+4]))
		assert.Equal(t, uint32(12), le.Uint32(b[l.cgdlUnitNumber:]))
		_, err = l.encodeGetPassthru("ada")
		require.Error(t, err, "no unit number")
		_, err = l.encodeGetPassthru("averyveryverylongname0")
		require.Error(t, err, "longer than DEV_IDLEN")

		// xpt(4) answers with the pass(4) periph on the same path.
		le.PutUint32(b[l.status:], 1)
		copy(b[l.cgdlPeriphName:], "pass\x00")
		le.PutUint32(b[l.cgdlUnitNumber:], 7)
		name, err := l.decodeGetPassthru(b)
		require.NoError(t, err)
		assert.Equal(t, "pass7", name)
		copy(b[l.cgdlPeriphName:], "da\x00\x00\x00")
		_, err = l.decodeGetPassthru(b)
		require.Error(t, err)
		copy(b[l.cgdlPeriphName:], "pass\x00")
		le.PutUint32(b[l.status:], 4) // CAM_REQ_CMP_ERR: no such device
		_, err = l.decodeGetPassthru(b)
		require.Error(t, err)
	}
}

func TestFreeBSDNVMePT(t *testing.T) {
	le := binary.LittleEndian
	for _, l := range []fbsdCCBLayout{fbsdLayoutAMD64, fbsdLayout386, fbsdLayoutARM} {
		b := l.encodeNVMePT(nvmeCmdGetHealthLog(), 0x55667788, 512)
		require.Len(t, b, l.nvmePTSize)
		assert.Equal(t, uint8(0x02), b[0], "opc")
		assert.Equal(t, uint32(0xFFFFFFFF), le.Uint32(b[4:]), "nsid")
		assert.Equal(t, uint32(0x007F8002), le.Uint32(b[40:]), "cdw10")
		assert.Equal(t, uint32(0x55667788), le.Uint32(b[l.nvmePTBuf:]))
		assert.Equal(t, uint32(512), le.Uint32(b[l.nvmePTLen:]))
		assert.Equal(t, uint32(1), le.Uint32(b[l.nvmePTIsRead:]))
		// Completion status: phase in bit 0, SC in bits 8:1, SCT in 11:9.
		le.PutUint16(b[l.nvmePTCpl+14:], 0x02<<1)
		require.ErrorIs(t, nvmeStatusErr(l.decodeNVMePTStatus(b)), ErrSMARTNotSupported)
		le.PutUint16(b[l.nvmePTCpl+14:], 1)
		require.NoError(t, nvmeStatusErr(l.decodeNVMePTStatus(b)), "phase bit alone is success")
	}
}

func TestFreeBSDNSID(t *testing.T) {
	b := make([]byte, fbsdSizeofNVMeGetNSID)
	copy(b, "nvme3\x00")
	binary.LittleEndian.PutUint32(b[256:], 1)
	ctrl, err := fbsdDecodeGetNSID(b)
	require.NoError(t, err)
	assert.Equal(t, "nvme3", ctrl)
	copy(b, "../x\x00")
	_, err = fbsdDecodeGetNSID(b)
	require.Error(t, err, "only nvmeN names")
}

func TestFreeBSDDiskList(t *testing.T) {
	got := fbsdDiskList("vtbd0 da1 ada0 nda0 md0 cd0 nvd1 da0 mmcsd0 vn3 nvme2")
	assert.Equal(t, []fbsdDisk{
		{name: "ada0", kind: fbsdDiskATA},
		{name: "da0", kind: fbsdDiskSCSI},
		{name: "da1", kind: fbsdDiskSCSI},
		{name: "mmcsd0", kind: fbsdDiskOther},
		{name: "nda0", kind: fbsdDiskNVMe},
		{name: "nvd1", kind: fbsdDiskNVMe},
		{name: "nvme2", kind: fbsdDiskNVMe}, // DragonFly names NVMe disks nvmeN
		{name: "vtbd0", kind: fbsdDiskOther},
	}, got)
	assert.Empty(t, fbsdDiskList(""))
}
