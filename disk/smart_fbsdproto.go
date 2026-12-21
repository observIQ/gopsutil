// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// FreeBSD CAM and NVMe pass-through encoding, kept free of build tags so
// the byte layouts are tested on every platform. The offsets and ioctl
// numbers were computed by the C compiler from the FreeBSD 15.2 headers
// (cam/cam_ccb.h, cam/scsi/scsi_pass.h, dev/nvme/nvme.h) for each
// architecture, from each architecture's own headers.

// fbsdCCBLayout holds the size of union ccb and the field offsets used in
// struct ccb_hdr, ccb_scsiio, ccb_ataio, ccb_getdevlist and
// nvme_pt_command for one architecture.
type fbsdCCBLayout struct {
	ccbSize, ptrSize                                 int
	camIOCommand, camGetPassthru, nvmePassthroughCmd uint64

	funcCode, status, flags, retryCount, timeout int

	csioDataPtr, csioDxferLen, csioSenseData int
	csioSenseLen, csioCDBLen, csioSCSIStatus int
	csioSenseResid, csioCDBIO, csioTagAction int

	ataioCmd, ataioRes, ataioDataPtr, ataioDxferLen int

	cgdlPeriphName, cgdlUnitNumber int

	nvmePTSize, nvmePTCpl, nvmePTBuf, nvmePTLen, nvmePTIsRead int

	senseSize int // sizeof(struct scsi_sense_data)
}

const (
	fbsdXPTSCSIIO   = 0x901
	fbsdXPTATAIO    = 0x918
	fbsdXPTGDEVLIST = 0x03

	fbsdCAMDirIn      = 0x40
	fbsdCAMDirNone    = 0xC0
	fbsdCAMDevQfrzDis = 0x400

	fbsdCAMStatusMask      = 0x3F
	fbsdCAMReqCmp          = 0x01
	fbsdCAMReqInvalid      = 0x06
	fbsdCAMSCSIStatusError = 0x0C
	fbsdCAMATAStatusError  = 0x1C
	fbsdCAMAutosnsValid    = 0x80

	fbsdCAMATAIO48Bit      = 0x01
	fbsdCAMATAIONeedResult = 0x08

	fbsdMsgSimpleQTag = 0x20
	fbsdSSDFullSize   = 252
	fbsdDevIDLen      = 16

	// NVME_GET_NSID fills struct nvme_get_nsid: char cdev[SPECNAMELEN+1]
	// then uint32_t nsid. Its size does not depend on the architecture.
	fbsdNVMeGetNSID       = 1090809346
	fbsdSizeofNVMeGetNSID = 260
	fbsdNVMeGetNSIDNSID   = 256
)

// fbsdLayoutAMD64 is LP64. arm64 shares it: the values computed from the
// 15.2 arm64 headers are identical.
var fbsdLayoutAMD64 = fbsdCCBLayout{
	ccbSize: 1248, ptrSize: 8,
	camIOCommand: 3303021058, camGetPassthru: 3303021059, nvmePassthroughCmd: 3228069376,
	funcCode: 80, status: 84, flags: 112, retryCount: 64, timeout: 176,
	csioDataPtr: 216, csioDxferLen: 224, csioSenseData: 228,
	csioSenseLen: 480, csioCDBLen: 481, csioSCSIStatus: 484,
	csioSenseResid: 485, csioCDBIO: 496, csioTagAction: 522,
	ataioCmd: 208, ataioRes: 222, ataioDataPtr: 240, ataioDxferLen: 248,
	cgdlPeriphName: 200, cgdlUnitNumber: 216,
	nvmePTSize: 104, nvmePTCpl: 64, nvmePTBuf: 80, nvmePTLen: 88, nvmePTIsRead: 92,
	senseSize: fbsdSSDFullSize,
}

var fbsdLayout386 = fbsdCCBLayout{
	ccbSize: 1160, ptrSize: 4,
	camIOCommand: 3297253890, camGetPassthru: 3297253891, nvmePassthroughCmd: 3227545088,
	funcCode: 44, status: 48, flags: 72, retryCount: 36, timeout: 108,
	csioDataPtr: 128, csioDxferLen: 132, csioSenseData: 136,
	csioSenseLen: 388, csioCDBLen: 389, csioSCSIStatus: 392,
	csioSenseResid: 393, csioCDBIO: 400, csioTagAction: 422,
	ataioCmd: 124, ataioRes: 138, ataioDataPtr: 152, ataioDxferLen: 156,
	cgdlPeriphName: 120, cgdlUnitNumber: 136,
	nvmePTSize: 96, nvmePTCpl: 64, nvmePTBuf: 80, nvmePTLen: 84, nvmePTIsRead: 88,
	senseSize: fbsdSSDFullSize,
}

// fbsdLayoutARM is armv7: 32-bit pointers, but 64-bit fields are 8-byte
// aligned (unlike i386), which moves everything after the first one.
var fbsdLayoutARM = fbsdCCBLayout{
	ccbSize: 1168, ptrSize: 4,
	camIOCommand: 3297778178, camGetPassthru: 3297778179, nvmePassthroughCmd: 3227545088,
	funcCode: 44, status: 48, flags: 72, retryCount: 36, timeout: 108,
	csioDataPtr: 136, csioDxferLen: 140, csioSenseData: 144,
	csioSenseLen: 396, csioCDBLen: 397, csioSCSIStatus: 400,
	csioSenseResid: 401, csioCDBIO: 408, csioTagAction: 430,
	ataioCmd: 132, ataioRes: 146, ataioDataPtr: 160, ataioDxferLen: 164,
	cgdlPeriphName: 128, cgdlUnitNumber: 144,
	nvmePTSize: 96, nvmePTCpl: 64, nvmePTBuf: 80, nvmePTLen: 84, nvmePTIsRead: 88,
	senseSize: fbsdSSDFullSize,
}

// fbsdLayoutDragonFly is DragonFly 6.4 amd64 (bus/cam/cam_ccb.h). Its CAM
// has no XPT_ATA_IO: ahci(4) presents SATA disks as da(4) and translates
// ATA PASS-THROUGH. Its scsi_sense_data is 32 bytes.
var fbsdLayoutDragonFly = fbsdCCBLayout{
	ccbSize: 720, ptrSize: 8,
	camIOCommand: 3268416770, camGetPassthru: 3268416771,
	funcCode: 80, status: 84, flags: 108, retryCount: 64, timeout: 144,
	csioDataPtr: 224, csioDxferLen: 232, csioSenseData: 236,
	csioSenseLen: 268, csioCDBLen: 269, csioSCSIStatus: 272,
	csioSenseResid: 273, csioCDBIO: 280, csioTagAction: 306,
	cgdlPeriphName: 208, cgdlUnitNumber: 224,
	senseSize: 32,
}

func (l fbsdCCBLayout) putPtr(b []byte, off int, p uint64) {
	if l.ptrSize == 8 {
		binary.LittleEndian.PutUint64(b[off:], p)
		return
	}
	binary.LittleEndian.PutUint32(b[off:], uint32(p))
}

func (l fbsdCCBLayout) header(funcCode, flags, timeoutMS uint32) []byte {
	b := make([]byte, l.ccbSize)
	le := binary.LittleEndian
	le.PutUint32(b[l.funcCode:], funcCode)
	le.PutUint32(b[l.flags:], flags)
	le.PutUint16(b[l.retryCount:], 1)
	le.PutUint32(b[l.timeout:], timeoutMS)
	return b
}

func fbsdDirFlags(dataLen int) uint32 {
	if dataLen > 0 {
		return fbsdCAMDirIn | fbsdCAMDevQfrzDis
	}
	return fbsdCAMDirNone | fbsdCAMDevQfrzDis
}

// encodeSCSIIO builds an XPT_SCSI_IO CCB for CAMIOCOMMAND on a pass(4)
// device. The CDB goes inline in cdb_io; data is a user address the caller
// keeps pinned.
func (l fbsdCCBLayout) encodeSCSIIO(cdb []byte, data uint64, dataLen int, timeoutMS uint32) []byte {
	b := l.header(fbsdXPTSCSIIO, fbsdDirFlags(dataLen), timeoutMS)
	l.putPtr(b, l.csioDataPtr, data)
	binary.LittleEndian.PutUint32(b[l.csioDxferLen:], uint32(dataLen))
	b[l.csioSenseLen] = uint8(l.senseSize)
	b[l.csioCDBLen] = uint8(len(cdb))
	copy(b[l.csioCDBIO:l.csioCDBIO+16], cdb)
	b[l.csioTagAction] = fbsdMsgSimpleQTag
	return b
}

// decodeSCSIIO returns the CAM status and the SCSI result of a completed
// XPT_SCSI_IO CCB.
func (l fbsdCCBLayout) decodeSCSIIO(b []byte) (uint32, scsiResult) {
	st := binary.LittleEndian.Uint32(b[l.status:])
	if st&fbsdCAMStatusMask == fbsdCAMReqCmp {
		return st, scsiResult{status: scsiStatusGood}
	}
	r := scsiResult{status: b[l.csioSCSIStatus]}
	if st&fbsdCAMAutosnsValid != 0 {
		n := int(b[l.csioSenseLen]) - int(b[l.csioSenseResid])
		if n > 0 && n <= l.senseSize {
			r.sense = append([]byte(nil), b[l.csioSenseData:l.csioSenseData+n]...)
		}
	}
	return st, r
}

func fbsdSCSIResultErr(st uint32, r scsiResult) error {
	switch st & fbsdCAMStatusMask {
	case fbsdCAMReqCmp:
		return nil
	case fbsdCAMSCSIStatusError:
		if err := scsiResultErr(r); err != nil {
			return err
		}
		return nil
	case fbsdCAMReqInvalid:
		return fmt.Errorf("CAM status %02Xh: %w", st&fbsdCAMStatusMask, ErrSMARTNotSupported)
	}
	return fmt.Errorf("CAM status %02Xh", st&fbsdCAMStatusMask)
}

// encodeATAIO builds an XPT_ATA_IO CCB, the native path for ada(4) disks.
// NEEDRESULT asks CAM to return the output registers.
func (l fbsdCCBLayout) encodeATAIO(c ataCommand, data uint64, dataLen int, timeoutMS uint32) []byte {
	b := l.header(fbsdXPTATAIO, fbsdDirFlags(dataLen), timeoutMS)
	r := b[l.ataioCmd:]
	r[0] = fbsdCAMATAIONeedResult
	if c.Ext {
		r[0] |= fbsdCAMATAIO48Bit
	}
	r[1] = c.Command
	r[2] = c.Features
	r[3] = uint8(c.LBA)
	r[4] = uint8(c.LBA >> 8)
	r[5] = uint8(c.LBA >> 16)
	r[6] = c.Device
	r[7] = uint8(c.LBA >> 24)
	r[8] = uint8(c.LBA >> 32)
	r[9] = uint8(c.LBA >> 40)
	r[11] = uint8(c.Count)
	r[12] = uint8(c.Count >> 8)
	l.putPtr(b, l.ataioDataPtr, data)
	binary.LittleEndian.PutUint32(b[l.ataioDxferLen:], uint32(dataLen))
	return b
}

// decodeATAIO returns the CAM status and the output registers (struct
// ata_res) of a completed XPT_ATA_IO CCB.
func (l fbsdCCBLayout) decodeATAIO(b []byte) (uint32, ataRegisters) {
	r := b[l.ataioRes : l.ataioRes+12]
	return binary.LittleEndian.Uint32(b[l.status:]), ataRegisters{
		Status: r[1],
		Error:  r[2],
		Device: r[6],
		LBA: uint64(r[3]) | uint64(r[4])<<8 | uint64(r[5])<<16 |
			uint64(r[7])<<24 | uint64(r[8])<<32 | uint64(r[9])<<40,
		Count: uint16(r[10]) | uint16(r[11])<<8,
	}
}

func fbsdATAResultErr(st uint32, regs ataRegisters, cmd uint8) error {
	switch st & fbsdCAMStatusMask {
	case fbsdCAMReqCmp:
		return nil
	case fbsdCAMATAStatusError:
		if regs.Error&ataErrorAbrt != 0 {
			return fmt.Errorf("ATA command %02Xh aborted: %w", cmd, ErrSMARTNotSupported)
		}
		return fmt.Errorf("ATA command %02Xh failed, error register %02Xh", cmd, regs.Error)
	case fbsdCAMReqInvalid:
		return fmt.Errorf("ATA command %02Xh, CAM status %02Xh: %w", cmd, st&fbsdCAMStatusMask, ErrSMARTNotSupported)
	}
	return fmt.Errorf("ATA command %02Xh, CAM status %02Xh", cmd, st&fbsdCAMStatusMask)
}

// encodeGetPassthru builds the XPT_GDEVLIST CCB that CAMGETPASSTHRU on
// xpt(4) fills with the pass(4) device on the same path as disk, as
// libcam's cam_open_device does.
func (l fbsdCCBLayout) encodeGetPassthru(disk string) ([]byte, error) {
	periph := strings.TrimRight(disk, "0123456789")
	unit, err := strconv.ParseUint(disk[len(periph):], 10, 32)
	if err != nil || periph == "" || len(periph) >= fbsdDevIDLen {
		return nil, fmt.Errorf("not a CAM device name: %q", disk)
	}
	b := l.header(fbsdXPTGDEVLIST, 0, 0)
	copy(b[l.cgdlPeriphName:], periph)
	binary.LittleEndian.PutUint32(b[l.cgdlUnitNumber:], uint32(unit))
	return b, nil
}

func (l fbsdCCBLayout) decodeGetPassthru(b []byte) (string, error) {
	if st := binary.LittleEndian.Uint32(b[l.status:]) & fbsdCAMStatusMask; st != fbsdCAMReqCmp {
		return "", fmt.Errorf("CAMGETPASSTHRU: CAM status %02Xh: %w", st, ErrSMARTNotSupported)
	}
	name := cString(b[l.cgdlPeriphName : l.cgdlPeriphName+fbsdDevIDLen])
	if name != "pass" {
		return "", fmt.Errorf("CAMGETPASSTHRU returned periph %q", name)
	}
	return fmt.Sprintf("pass%d", binary.LittleEndian.Uint32(b[l.cgdlUnitNumber:])), nil
}

// encodeNVMePT builds struct nvme_pt_command for NVME_PASSTHROUGH_CMD on
// the controller node, which sends it on the admin queue.
func (l fbsdCCBLayout) encodeNVMePT(c nvmeAdminCommand, data uint64, dataLen int) []byte {
	b := make([]byte, l.nvmePTSize)
	le := binary.LittleEndian
	b[0] = c.Opcode
	le.PutUint32(b[4:], c.NSID)
	for i, v := range []uint32{c.CDW10, c.CDW11, c.CDW12, c.CDW13, c.CDW14, c.CDW15} {
		le.PutUint32(b[40+4*i:], v)
	}
	l.putPtr(b, l.nvmePTBuf, data)
	le.PutUint32(b[l.nvmePTLen:], uint32(dataLen))
	if dataLen > 0 {
		le.PutUint32(b[l.nvmePTIsRead:], 1)
	}
	return b
}

// decodeNVMePTStatus converts the completion status word (phase in bit 0,
// SC in bits 8:1, SCT in bits 11:9) to the SCT<<8|SC form nvmeStatusErr
// takes.
func (l fbsdCCBLayout) decodeNVMePTStatus(b []byte) uint32 {
	s := uint32(binary.LittleEndian.Uint16(b[l.nvmePTCpl+14:]))
	return (s>>9&0x7)<<8 | s>>1&0xFF
}

// fbsdDecodeGetNSID returns the controller name from struct nvme_get_nsid.
func fbsdDecodeGetNSID(b []byte) (string, error) {
	if len(b) < fbsdSizeofNVMeGetNSID {
		return "", errors.New("short nvme_get_nsid")
	}
	name := cString(b[:fbsdNVMeGetNSIDNSID])
	if !strings.HasPrefix(name, "nvme") || strings.TrimLeft(name[4:], "0123456789") != "" || len(name) == 4 {
		return "", fmt.Errorf("NVME_GET_NSID returned %q", name)
	}
	return name, nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

type fbsdDiskKind uint8

const (
	fbsdDiskOther fbsdDiskKind = iota
	fbsdDiskATA
	fbsdDiskSCSI
	fbsdDiskNVMe
)

type fbsdDisk struct {
	name string
	kind fbsdDiskKind
}

// fbsdDiskList parses kern.disks. Memory disks and optical drives carry
// no health data and are left out.
func fbsdDiskList(kernDisks string) []fbsdDisk {
	var disks []fbsdDisk
	for _, name := range strings.Fields(kernDisks) {
		unit := strings.TrimRight(name, "0123456789")
		var kind fbsdDiskKind
		switch unit {
		case "md", "cd", "vn":
			continue
		case "ada":
			kind = fbsdDiskATA
		case "da":
			kind = fbsdDiskSCSI
		case "nda", "nvd", "nvme":
			kind = fbsdDiskNVMe
		default:
			kind = fbsdDiskOther
		}
		disks = append(disks, fbsdDisk{name: name, kind: kind})
	}
	sort.Slice(disks, func(i, j int) bool { return disks[i].name < disks[j].name })
	return disks
}

// DragonFly's nvme(4) disk node answers NVMEIOCGETLOG
// (sys/dev/disk/nvme/nvme_ioctl.h), which reads one log page with NSID
// FFFFFFFFh and nothing else. struct nvme_getlog_ioctl is lid, a pad
// byte, the 16-bit status code, ret_size, beg_offset, then a 4096-byte
// data union.
const (
	dflyGetLogSize     = 12 + 4096
	dflyNVMeIOCGetLog  = 0xC0000000 | dflyGetLogSize<<16 | 'O'<<8
	dflyGetLogInfoOffs = 12
)

func dflyEncodeGetLog(c nvmeAdminCommand, dataLen int) ([]byte, error) {
	if err := c.checkAllowed(); err != nil {
		return nil, err
	}
	if c.Opcode != nvmeAdminGetLogPage {
		return nil, fmt.Errorf("NVMEIOCGETLOG reads log pages only: %w", ErrSMARTNotSupported)
	}
	if dataLen < 4 || dataLen%4 != 0 || dataLen > dflyGetLogSize-dflyGetLogInfoOffs {
		return nil, fmt.Errorf("log page length %d", dataLen)
	}
	b := make([]byte, dflyGetLogSize)
	b[0] = uint8(c.CDW10)
	binary.LittleEndian.PutUint32(b[4:], uint32(dataLen))
	return b, nil
}

func dflyDecodeGetLog(b, data []byte) error {
	if err := nvmeStatusErr(uint32(binary.LittleEndian.Uint16(b[2:]) & 0xFF)); err != nil {
		return err
	}
	copy(data, b[dflyGetLogInfoOffs:])
	return nil
}
