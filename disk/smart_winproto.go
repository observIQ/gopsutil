// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Encoders and decoders for the Windows storage IOCTL structures, written
// from the Windows SDK headers (ntddscsi.h, winioctl.h, ntddstor.h). They
// build byte buffers field by field rather than casting Go structs, so
// they are OS-independent and tested on every platform. ptrSize is the
// size of ULONG_PTR: 8 on 64-bit Windows, 4 on 32-bit.

const (
	// IOCTL codes from ntddscsi.h and winioctl.h, as CTL_CODE(DeviceType,
	// Function, Method, Access) = DeviceType<<16 | Access<<14 |
	// Function<<2 | Method.
	winIOCTLStorageQueryProperty = 0x002D1400 // IOCTL_STORAGE_BASE 2Dh, 0500h, METHOD_BUFFERED, FILE_ANY_ACCESS
	winIOCTLATAPassThrough       = 0x0004D02C // IOCTL_SCSI_BASE 04h, 040Bh, METHOD_BUFFERED, FILE_READ_ACCESS|FILE_WRITE_ACCESS
	winIOCTLSCSIPassThrough      = 0x0004D004 // IOCTL_SCSI_BASE 04h, 0401h, METHOD_BUFFERED, FILE_READ_ACCESS|FILE_WRITE_ACCESS

	winSenseLen = 32

	winStorageDeviceProperty                  = 0
	winStorageAdapterProtocolSpecificProperty = 49
	winStorageDeviceProtocolSpecificProperty  = 50
	winStorageDeviceTemperatureProperty       = 52

	winProtocolTypeNVMe     = 3
	winNVMeDataTypeIdentify = 1
	winNVMeDataTypeLogPage  = 2

	winATAFlagsDRDYRequired = 0x01
	winATAFlagsDataIn       = 0x02
	winATAFlags48Bit        = 0x08

	winSCSIIoctlDataIn          = 1
	winSCSIIoctlDataUnspecified = 2

	winProtocolSpecificDataSize = 40

	// STORAGE_BUS_TYPE values.
	winBusTypeSCSI              = 0x01
	winBusTypeATAPI             = 0x02
	winBusTypeATA               = 0x03
	winBusTypeUSB               = 0x07
	winBusTypeRAID              = 0x08
	winBusTypeISCSI             = 0x09
	winBusTypeSAS               = 0x0A
	winBusTypeSATA              = 0x0B
	winBusTypeVirtual           = 0x0E
	winBusTypeFileBackedVirtual = 0x0F
	winBusTypeSpaces            = 0x10
	winBusTypeNVMe              = 0x11
)

// winBusSupported refuses the bus types that are never a physical device
// with SMART: virtual disks, file-backed virtual disks and Storage Spaces.
func winBusSupported(busType uint32) error {
	switch busType {
	case winBusTypeVirtual, winBusTypeFileBackedVirtual, winBusTypeSpaces:
		return fmt.Errorf("virtual disk (bus type %d): %w", busType, ErrSMARTNotSupported)
	}
	return nil
}

type winDeviceDescriptor struct {
	vendor, product, revision, serial string
	busType                           uint32
}

func winPutPtr(b []byte, ptrSize int, v uint64) {
	if ptrSize == 8 {
		binary.LittleEndian.PutUint64(b, v)
		return
	}
	binary.LittleEndian.PutUint32(b, uint32(v))
}

// winATAHeaderSize is sizeof(ATA_PASS_THROUGH_EX).
func winATAHeaderSize(ptrSize int) int {
	if ptrSize == 8 {
		return 48
	}
	return 40
}

// winEncodeATAPassThroughEx builds an ATA_PASS_THROUGH_EX header followed
// by a dataLen-byte data area, for IOCTL_ATA_PASS_THROUGH.
func winEncodeATAPassThroughEx(c ataCommand, dataLen int, timeoutSec uint32, ptrSize int) []byte {
	hdr := winATAHeaderSize(ptrSize)
	b := make([]byte, hdr+dataLen)
	le := binary.LittleEndian
	le.PutUint16(b[0:], uint16(hdr))
	flags := uint16(winATAFlagsDRDYRequired)
	if c.Protocol == ataPIOIn {
		flags |= winATAFlagsDataIn
	}
	if c.Ext {
		flags |= winATAFlags48Bit
	}
	le.PutUint16(b[2:], flags)
	le.PutUint32(b[8:], uint32(dataLen))
	le.PutUint32(b[12:], timeoutSec)
	ptrOff := 24
	if ptrSize == 4 {
		ptrOff = 20
	}
	winPutPtr(b[ptrOff:], ptrSize, uint64(hdr))
	prev, cur := b[hdr-16:hdr-8], b[hdr-8:hdr]
	cur[0] = c.Features
	cur[1] = byte(c.Count)
	cur[2] = byte(c.LBA)
	cur[3] = byte(c.LBA >> 8)
	cur[4] = byte(c.LBA >> 16)
	cur[5] = c.Device
	cur[6] = c.Command
	if c.Ext {
		prev[1] = byte(c.Count >> 8)
		prev[2] = byte(c.LBA >> 24)
		prev[3] = byte(c.LBA >> 32)
		prev[4] = byte(c.LBA >> 40)
	}
	return b
}

// winDecodeATAPassThroughEx reads the output registers from
// CurrentTaskFile.
func winDecodeATAPassThroughEx(b []byte, ptrSize int) (ataRegisters, error) {
	hdr := winATAHeaderSize(ptrSize)
	if len(b) < hdr {
		return ataRegisters{}, errors.New("ATA_PASS_THROUGH_EX: short buffer")
	}
	cur := b[hdr-8 : hdr]
	return ataRegisters{
		Error:  cur[0],
		Count:  uint16(cur[1]),
		LBA:    uint64(cur[2]) | uint64(cur[3])<<8 | uint64(cur[4])<<16,
		Device: cur[5],
		Status: cur[6],
	}, nil
}

// winSCSIHeaderSize is sizeof(SCSI_PASS_THROUGH).
func winSCSIHeaderSize(ptrSize int) int {
	if ptrSize == 8 {
		return 56
	}
	return 44
}

// winEncodeSCSIPassThrough builds a SCSI_PASS_THROUGH header, a sense
// area and a dataLen-byte data area, for IOCTL_SCSI_PASS_THROUGH.
func winEncodeSCSIPassThrough(cdb []byte, dataLen int, timeoutSec uint32, ptrSize int) []byte {
	hdr := winSCSIHeaderSize(ptrSize)
	b := make([]byte, hdr+winSenseLen+dataLen)
	le := binary.LittleEndian
	le.PutUint16(b[0:], uint16(hdr))
	b[6] = byte(len(cdb))
	b[7] = winSenseLen
	b[8] = winSCSIIoctlDataUnspecified
	if dataLen > 0 {
		b[8] = winSCSIIoctlDataIn
	}
	le.PutUint32(b[12:], uint32(dataLen))
	le.PutUint32(b[16:], timeoutSec)
	ptrOff, senseOff, cdbOff := 24, 32, 36
	if ptrSize == 4 {
		ptrOff, senseOff, cdbOff = 20, 24, 28
	}
	winPutPtr(b[ptrOff:], ptrSize, uint64(hdr+winSenseLen))
	le.PutUint32(b[senseOff:], uint32(hdr))
	copy(b[cdbOff:cdbOff+16], cdb)
	return b
}

func winDecodeSCSIPassThrough(b []byte, ptrSize int) (scsiResult, []byte, error) {
	hdr := winSCSIHeaderSize(ptrSize)
	if len(b) < hdr+winSenseLen {
		return scsiResult{}, nil, errors.New("SCSI_PASS_THROUGH: short buffer")
	}
	n := min(int(b[7]), winSenseLen)
	return scsiResult{status: b[2], sense: append([]byte{}, b[hdr:hdr+n]...)}, b[hdr+winSenseLen:], nil
}

// winEncodeProtocolQuery builds a STORAGE_PROPERTY_QUERY carrying a
// STORAGE_PROTOCOL_SPECIFIC_DATA request, with room for dataLen bytes of
// reply.
func winEncodeProtocolQuery(propertyID, protocolType, dataType, requestValue uint32, dataLen int) []byte {
	b := make([]byte, 8+winProtocolSpecificDataSize+dataLen)
	le := binary.LittleEndian
	le.PutUint32(b[0:], propertyID)
	le.PutUint32(b[4:], 0) // PropertyStandardQuery
	p := b[8:]
	le.PutUint32(p[0:], protocolType)
	le.PutUint32(p[4:], dataType)
	le.PutUint32(p[8:], requestValue)
	le.PutUint32(p[16:], winProtocolSpecificDataSize)
	le.PutUint32(p[20:], uint32(dataLen))
	return b
}

// winDecodeProtocolReply returns the payload of a
// STORAGE_PROTOCOL_DATA_DESCRIPTOR, checking it holds want bytes.
func winDecodeProtocolReply(b []byte, want int) ([]byte, error) {
	if len(b) < 8+winProtocolSpecificDataSize {
		return nil, errors.New("protocol data descriptor: short buffer")
	}
	p := b[8:]
	off := int(binary.LittleEndian.Uint32(p[16:]))
	n := int(binary.LittleEndian.Uint32(p[20:]))
	if n < want {
		return nil, fmt.Errorf("protocol data descriptor: %d bytes returned, want %d", n, want)
	}
	// off > len(p)-want, not off+want > len(p): on 32-bit Windows a
	// hostile offset near 2^31 would overflow the sum.
	if off < 0 || off > len(p)-want {
		return nil, errors.New("protocol data descriptor: data offset beyond buffer")
	}
	return p[off : off+want], nil
}

func winCString(b []byte, off uint32) string {
	if off == 0 || int(off) >= len(b) {
		return ""
	}
	return trimDeviceString(b[off:])
}

// winParseDeviceDescriptor parses STORAGE_DEVICE_DESCRIPTOR.
func winParseDeviceDescriptor(b []byte) (winDeviceDescriptor, error) {
	if len(b) < 36 {
		return winDeviceDescriptor{}, errors.New("device descriptor: short buffer")
	}
	le := binary.LittleEndian
	return winDeviceDescriptor{
		vendor:   winCString(b, le.Uint32(b[12:])),
		product:  winCString(b, le.Uint32(b[16:])),
		revision: winCString(b, le.Uint32(b[20:])),
		serial:   winCString(b, le.Uint32(b[24:])),
		busType:  le.Uint32(b[28:]),
	}, nil
}

// winParseTemperature reads the device temperature (entry index 0) from a
// STORAGE_TEMPERATURE_DATA_DESCRIPTOR.
func winParseTemperature(b []byte) (int64, bool) {
	if len(b) < 24 {
		return 0, false
	}
	le := binary.LittleEndian
	n := int(le.Uint16(b[12:]))
	for i := 0; i < n; i++ {
		e := b[24+16*i:]
		if len(e) < 16 {
			return 0, false
		}
		if le.Uint16(e[0:]) == 0 {
			return int64(int16(le.Uint16(e[2:]))), true
		}
	}
	return 0, false
}

// winNVMeRequest maps an allowed admin command to the protocol-specific
// query that asks the in-box NVMe driver for the same data.
func winNVMeRequest(c nvmeAdminCommand) (dataType, value uint32, err error) {
	if err := c.checkAllowed(); err != nil {
		return 0, 0, err
	}
	if c.Opcode == nvmeAdminIdentify {
		return winNVMeDataTypeIdentify, c.CDW10 & 0xFF, nil
	}
	return winNVMeDataTypeLogPage, c.CDW10 & 0xFF, nil
}
