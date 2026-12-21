// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Layouts from the Windows SDK headers ntddscsi.h and winioctl.h. Windows
// is little-endian on every architecture; ULONG_PTR is 8 bytes on 64-bit
// and 4 on 32-bit.

func TestWinATAPassThroughEx(t *testing.T) {
	for _, ptr := range []int{8, 4} {
		hdr := 48
		if ptr == 4 {
			hdr = 40
		}
		b := winEncodeATAPassThroughEx(ataCmdSMARTReadData(), 512, 7, ptr)
		require.Len(t, b, hdr+512, "ptr %d", ptr)
		le := binary.LittleEndian
		assert.Equal(t, uint16(hdr), le.Uint16(b[0:]), "Length")
		assert.Equal(t, uint16(0x01|0x02), le.Uint16(b[2:]), "AtaFlags DRDY_REQUIRED|DATA_IN")
		assert.Equal(t, uint32(512), le.Uint32(b[8:]), "DataTransferLength")
		assert.Equal(t, uint32(7), le.Uint32(b[12:]), "TimeOutValue seconds")
		off := 24
		if ptr == 4 {
			off = 20
		}
		if ptr == 8 {
			assert.Equal(t, uint64(hdr), le.Uint64(b[off:]), "DataBufferOffset")
		} else {
			assert.Equal(t, uint32(hdr), le.Uint32(b[off:]), "DataBufferOffset")
		}
		cur := hdr - 8
		assert.Equal(t, []byte{0xD0, 1, 0, 0x4F, 0xC2, 0, 0xB0, 0}, b[cur:cur+8], "CurrentTaskFile")
		assert.Equal(t, make([]byte, 8), b[cur-8:cur], "PreviousTaskFile")

		// 48-bit command: the high bytes go to PreviousTaskFile.
		b = winEncodeATAPassThroughEx(ataCmdReadLogExt(3), 512, 5, ptr)
		assert.Equal(t, uint16(0x01|0x02|0x08), le.Uint16(b[2:]))
		assert.Equal(t, []byte{0, 1, 0x04, 0x03, 0, 0x40, 0x2F, 0}, b[cur:cur+8])

		// The allowed 48-bit commands have zero high bytes, so check the
		// PreviousTaskFile split with a command that has none: count
		// bits 15:8 and LBA bits 47:24 go there, the low halves stay in
		// CurrentTaskFile.
		wide := ataCommand{Command: 0x2F, Count: 0x0201, LBA: 0x060504030201, Device: 0x40, Ext: true, Protocol: ataPIOIn}
		b = winEncodeATAPassThroughEx(wide, 512, 5, ptr)
		assert.Equal(t, []byte{0, 0x01, 0x01, 0x02, 0x03, 0x40, 0x2F, 0}, b[cur:cur+8], "CurrentTaskFile low bytes")
		assert.Equal(t, []byte{0, 0x02, 0x04, 0x05, 0x06, 0, 0, 0}, b[cur-8:cur], "PreviousTaskFile high bytes")

		// Non-data: no data flag, no buffer.
		b = winEncodeATAPassThroughEx(ataCmdSMARTReturnStatus(), 0, 5, ptr)
		require.Len(t, b, hdr)
		assert.Equal(t, uint16(0x01), le.Uint16(b[2:]))

		// Output registers come back in CurrentTaskFile.
		copy(b[cur:], []byte{0x00, 0xFF, 0x00, 0xF4, 0x2C, 0xA0, 0x50, 0})
		regs, err := winDecodeATAPassThroughEx(b, ptr)
		require.NoError(t, err)
		assert.Equal(t, ataRegisters{Error: 0, Count: 0xFF, LBA: 0x2CF400, Device: 0xA0, Status: 0x50}, regs)
		_, err = winDecodeATAPassThroughEx(b[:10], ptr)
		require.Error(t, err)
	}
}

func TestWinSCSIPassThrough(t *testing.T) {
	for _, ptr := range []int{8, 4} {
		hdr, dataOff, senseOff, cdbOff := 56, 24, 32, 36
		if ptr == 4 {
			hdr, dataOff, senseOff, cdbOff = 44, 20, 24, 28
		}
		cdb := scsiCDBLogSense(0x2F)
		b := winEncodeSCSIPassThrough(cdb, 1024, 9, ptr)
		require.Len(t, b, hdr+winSenseLen+1024)
		le := binary.LittleEndian
		assert.Equal(t, uint16(hdr), le.Uint16(b[0:]), "Length")
		assert.Equal(t, uint8(len(cdb)), b[6], "CdbLength")
		assert.Equal(t, uint8(winSenseLen), b[7], "SenseInfoLength")
		assert.Equal(t, uint8(1), b[8], "DataIn = SCSI_IOCTL_DATA_IN")
		assert.Equal(t, uint32(1024), le.Uint32(b[12:]))
		assert.Equal(t, uint32(9), le.Uint32(b[16:]))
		if ptr == 8 {
			assert.Equal(t, uint64(hdr+winSenseLen), le.Uint64(b[dataOff:]))
		} else {
			assert.Equal(t, uint32(hdr+winSenseLen), le.Uint32(b[dataOff:]))
		}
		assert.Equal(t, uint32(hdr), le.Uint32(b[senseOff:]))
		assert.Equal(t, cdb, b[cdbOff:cdbOff+len(cdb)])

		b[2] = 0x02 // ScsiStatus CHECK CONDITION
		b[7] = 8    // sense bytes returned
		copy(b[hdr:], []byte{0x72, 0x05, 0x20, 0x00, 0, 0, 0, 0})
		copy(b[hdr+winSenseLen:], []byte{1, 2, 3})
		res, data, err := winDecodeSCSIPassThrough(b, ptr)
		require.NoError(t, err)
		assert.Equal(t, uint8(2), res.status)
		assert.Equal(t, []byte{0x72, 0x05, 0x20, 0x00, 0, 0, 0, 0}, res.sense)
		assert.Equal(t, []byte{1, 2, 3}, data[:3])

		// A driver that reports more sense than the area holds is
		// clamped to the area.
		b[7] = 200
		res, _, err = winDecodeSCSIPassThrough(b, ptr)
		require.NoError(t, err)
		assert.Len(t, res.sense, winSenseLen)
		_, _, err = winDecodeSCSIPassThrough(b[:hdr+winSenseLen-1], ptr)
		require.Error(t, err, "short buffer")

		b = winEncodeSCSIPassThrough(scsiCDBInquiry(false, 0, 96), 0, 9, ptr)
		assert.Equal(t, uint8(2), b[8], "no data: SCSI_IOCTL_DATA_UNSPECIFIED")
	}
}

func TestWinProtocolQuery(t *testing.T) {
	q := winEncodeProtocolQuery(winStorageAdapterProtocolSpecificProperty, winProtocolTypeNVMe, winNVMeDataTypeLogPage, 2, 512)
	require.Len(t, q, 8+40+512)
	le := binary.LittleEndian
	assert.Equal(t, uint32(49), le.Uint32(q[0:]), "PropertyId")
	assert.Equal(t, uint32(0), le.Uint32(q[4:]), "PropertyStandardQuery")
	assert.Equal(t, uint32(3), le.Uint32(q[8:]), "ProtocolTypeNvme")
	assert.Equal(t, uint32(2), le.Uint32(q[12:]), "NVMeDataTypeLogPage")
	assert.Equal(t, uint32(2), le.Uint32(q[16:]), "log identifier")
	assert.Equal(t, uint32(40), le.Uint32(q[24:]), "ProtocolDataOffset")
	assert.Equal(t, uint32(512), le.Uint32(q[28:]), "ProtocolDataLength")

	// The reply is a STORAGE_PROTOCOL_DATA_DESCRIPTOR: Version, Size, then
	// the specific data header with the offset of the payload, counted
	// from the start of that header. Use an offset other than 40 so a
	// decoder that ignores the field shows up.
	out := make([]byte, 8+48+512)
	le.PutUint32(out[8+16:], 48)
	le.PutUint32(out[8+20:], 512)
	out[8+40] = 0xEE
	out[8+48] = 0xAB
	out[8+48+511] = 0xCD
	data, err := winDecodeProtocolReply(out, 512)
	require.NoError(t, err)
	require.Len(t, data, 512)
	assert.Equal(t, byte(0xAB), data[0])
	assert.Equal(t, byte(0xCD), data[511])
	le.PutUint32(out[8+20:], 100)
	_, err = winDecodeProtocolReply(out, 512)
	require.Error(t, err, "short payload")
	le.PutUint32(out[8+20:], 512)
	for _, off := range []uint32{4000, 0x7FFFFF00, 0xFFFFFFF0} {
		le.PutUint32(out[8+16:], off)
		assert.NotPanics(t, func() {
			_, err = winDecodeProtocolReply(out, 512)
		}, "offset %#x", off)
		require.Error(t, err, "offset %#x beyond buffer", off)
	}
	_, err = winDecodeProtocolReply(out[:8+39], 512)
	require.Error(t, err, "short descriptor")

	// An Identify reply carries 4096 bytes.
	id := make([]byte, 8+40+nvmeIdentifySize)
	le.PutUint32(id[8+16:], 40)
	le.PutUint32(id[8+20:], nvmeIdentifySize)
	id[8+40+nvmeIdentifySize-1] = 0x11
	data, err = winDecodeProtocolReply(id, nvmeIdentifySize)
	require.NoError(t, err)
	require.Len(t, data, nvmeIdentifySize)
	assert.Equal(t, byte(0x11), data[nvmeIdentifySize-1])
}

func TestWinDeviceDescriptor(t *testing.T) {
	b := make([]byte, 128)
	le := binary.LittleEndian
	// Version is sizeof(STORAGE_DEVICE_DESCRIPTOR), as drivers fill it,
	// so an offset of 0 would point at printable bytes.
	le.PutUint32(b[0:], 40)
	le.PutUint32(b[4:], 128)
	le.PutUint32(b[12:], 40)
	le.PutUint32(b[16:], 50)
	le.PutUint32(b[20:], 80)
	le.PutUint32(b[24:], 90)
	le.PutUint32(b[28:], 17)
	copy(b[40:], "NVMe\x00")
	copy(b[50:], "nvme_card-pd\x00")
	copy(b[80:], "2\x00")
	copy(b[90:], "0nvme_card-pd0\x00")
	d, err := winParseDeviceDescriptor(b)
	require.NoError(t, err)
	assert.Equal(t, winDeviceDescriptor{vendor: "NVMe", product: "nvme_card-pd", revision: "2", serial: "0nvme_card-pd0", busType: 17}, d)

	le.PutUint32(b[24:], 0) // no serial
	le.PutUint32(b[12:], 500)
	assert.NotPanics(t, func() { d, err = winParseDeviceDescriptor(b) })
	require.NoError(t, err)
	assert.Empty(t, d.serial)
	assert.Empty(t, d.vendor, "offset beyond buffer is ignored")
	_, err = winParseDeviceDescriptor(b[:20])
	require.Error(t, err)
}

func TestWinTemperatureDescriptor(t *testing.T) {
	b := make([]byte, 24+16*2)
	le := binary.LittleEndian
	le.PutUint16(b[12:], 2)
	le.PutUint16(b[24:], 1)
	le.PutUint16(b[26:], uint16(45))
	le.PutUint16(b[40:], 0)
	le.PutUint16(b[42:], 0xFFFB) // -5 C at index 0
	got, ok := winParseTemperature(b)
	require.True(t, ok)
	assert.Equal(t, int64(-5), got, "index 0 is the device temperature")

	// InfoCount says 2, but the buffer ends after the first entry, which
	// is not index 0.
	assert.NotPanics(t, func() { _, ok = winParseTemperature(b[:24+16]) })
	assert.False(t, ok, "truncated entries")

	le.PutUint16(b[12:], 0)
	_, ok = winParseTemperature(b)
	assert.False(t, ok)
	assert.NotPanics(t, func() { _, ok = winParseTemperature(b[:10]) })
	assert.False(t, ok)
}

func TestWinNVMeRequest(t *testing.T) {
	dt, val, err := winNVMeRequest(nvmeCmdGetHealthLog())
	require.NoError(t, err)
	assert.Equal(t, []uint32{winNVMeDataTypeLogPage, 2}, []uint32{dt, val})
	dt, val, err = winNVMeRequest(nvmeCmdIdentifyController())
	require.NoError(t, err)
	assert.Equal(t, []uint32{winNVMeDataTypeIdentify, 1}, []uint32{dt, val})
	_, _, err = winNVMeRequest(nvmeAdminCommand{Opcode: 0x14})
	require.Error(t, err)
}

// STORAGE_PROPERTY_ID values from ntddstor.h. 51 and 52 are the adapter
// and device temperature properties; 53 and 54 are the physical topology
// properties.
func TestWinStoragePropertyIDs(t *testing.T) {
	assert.Equal(t, 0, winStorageDeviceProperty)
	assert.Equal(t, 49, winStorageAdapterProtocolSpecificProperty)
	assert.Equal(t, 50, winStorageDeviceProtocolSpecificProperty)
	assert.Equal(t, 52, winStorageDeviceTemperatureProperty)
}

// CTL_CODE from winioctl.h, applied to the values in ntddscsi.h and
// ntddstor.h.
func TestWinIOCTLCodes(t *testing.T) {
	ctl := func(devType, function, method, access uint32) uint32 {
		return devType<<16 | access<<14 | function<<2 | method
	}
	const (
		ioctlSCSIBase    = 0x04
		ioctlStorageBase = 0x2D
		methodBuffered   = 0
		fileAnyAccess    = 0
		fileReadWrite    = 1 | 2
	)
	assert.Equal(t, ctl(ioctlStorageBase, 0x0500, methodBuffered, fileAnyAccess), uint32(winIOCTLStorageQueryProperty), "IOCTL_STORAGE_QUERY_PROPERTY")
	assert.Equal(t, ctl(ioctlSCSIBase, 0x040B, methodBuffered, fileReadWrite), uint32(winIOCTLATAPassThrough), "IOCTL_ATA_PASS_THROUGH")
	assert.Equal(t, ctl(ioctlSCSIBase, 0x0401, methodBuffered, fileReadWrite), uint32(winIOCTLSCSIPassThrough), "IOCTL_SCSI_PASS_THROUGH")
}

func TestWinBusSupported(t *testing.T) {
	for _, bus := range []uint32{winBusTypeVirtual, winBusTypeFileBackedVirtual, winBusTypeSpaces} {
		require.ErrorIs(t, winBusSupported(bus), ErrSMARTNotSupported, "bus type %d", bus)
	}
	for _, bus := range []uint32{winBusTypeSCSI, winBusTypeATA, winBusTypeSATA, winBusTypeSAS, winBusTypeNVMe, winBusTypeUSB, winBusTypeRAID} {
		require.NoError(t, winBusSupported(bus), "bus type %d", bus)
	}
}
