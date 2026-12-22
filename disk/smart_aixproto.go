// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
)

// AIX pass-through encoding, kept free of build tags so it is tested on
// every platform. Offsets were printed by a C program that compiled the
// structures from the AIX 7.2 TL5 SP11 headers (sys/scdisk.h, sys/scsi.h,
// sys/scsi_buf.h, sys/nvme.h, sys/buf.h) as LP64. AIX is big-endian.

const (
	aixDKPassthru        = 0x17
	aixSizeofScPassthru  = 168
	aixSCSIVersion2      = 2
	aixSCSimpleQ         = 0x01
	aixBRead             = 0x01
	aixSCMixIO           = 0x01
	aixSCSIErrorValid    = 0x01
	aixAdapterErrorValid = 0x02
	aixAutosenseValid    = 0x01

	aixNVMePassthru       = 0x1000
	aixSizeofNVMePassthru = 168
	aixNVMeBlockedOpcode  = 0xFF01
)

// errAIXNoStatus reports a pass-through ioctl that failed without filling
// in a reason. The errno then says why.
var errAIXNoStatus = errors.New("pass-through failed without a status")

// aixEncodeScPassthru builds struct sc_passthru. The timeout is in
// seconds. SC_MIX_IO lets the command run beside other I/O; without it the
// disk driver quiesces the disk first.
func aixEncodeScPassthru(cdb []byte, data uint64, dataLen int, sense uint64, senseLen, timeout int) []byte {
	b := make([]byte, aixSizeofScPassthru)
	be := binary.BigEndian
	be.PutUint16(b[0:], aixSCSIVersion2)
	b[9] = aixSCSimpleQ
	if dataLen > 0 {
		b[10] = aixBRead
	}
	b[11] = aixSCMixIO
	be.PutUint16(b[14:], uint16(len(cdb)))
	be.PutUint16(b[18:], uint16(senseLen))
	be.PutUint32(b[20:], uint32(timeout))
	be.PutUint64(b[24:], uint64(dataLen))
	be.PutUint64(b[48:], data)
	be.PutUint64(b[56:], sense)
	copy(b[64:128], cdb)
	return b
}

// aixDecodeScPassthru reads the result of DK_PASSTHRU. failed says that the
// ioctl returned an error.
func aixDecodeScPassthru(b, sense []byte, failed bool) (scsiResult, error) {
	switch validity := b[2]; {
	case validity&aixSCSIErrorValid != 0 && b[3] != scsiStatusGood:
		r := scsiResult{status: b[3]}
		if b[6]&aixAutosenseValid != 0 {
			r.sense = append([]byte(nil), sense...)
		}
		return r, nil
	case validity&aixAdapterErrorValid != 0:
		return scsiResult{}, fmt.Errorf("DK_PASSTHRU: adapter status %02Xh (type %d)", b[5], b[4])
	}
	if !failed {
		return scsiResult{status: scsiStatusGood}, nil
	}
	if field := binary.BigEndian.Uint16(b[16:]); field != 0 {
		return scsiResult{}, fmt.Errorf("DK_PASSTHRU: invalid request field %d", field)
	}
	return scsiResult{}, errAIXNoStatus
}

// aixEncodeNVMe converts an allowed admin command to struct nvme_passthru.
// The timeout is in seconds.
func aixEncodeNVMe(c nvmeAdminCommand, data uint64, dataLen, timeout int) ([]byte, error) {
	if err := c.checkAllowed(); err != nil {
		return nil, err
	}
	b := make([]byte, aixSizeofNVMePassthru)
	be := binary.BigEndian
	b[8] = c.Opcode
	be.PutUint16(b[10:], uint16(timeout))
	be.PutUint32(b[12:], c.NSID)
	be.PutUint32(b[16:], uint32(dataLen))
	be.PutUint64(b[24:], data)
	for i, dw := range []uint32{c.CDW10, c.CDW11, c.CDW12, c.CDW13, c.CDW14, c.CDW15} {
		be.PutUint32(b[32+4*i:], dw)
	}
	return b, nil
}

// aixDecodeNVMe reads the result of NVME_PASSTHRU. When the ioctl fails,
// resp.status holds a driver error code. When it succeeds, resp.status is
// the NVMe status field with the phase bit (bit 0) cleared.
func aixDecodeNVMe(b []byte, failed bool) error {
	status := binary.BigEndian.Uint16(b[136:])
	switch {
	case !failed:
		return nvmeStatusErr(uint32(status>>1) & 0x7FF)
	case status == aixNVMeBlockedOpcode:
		return fmt.Errorf("NVME_PASSTHRU: opcode blocked by the driver: %w", ErrSMARTNotSupported)
	case status != 0:
		return fmt.Errorf("NVME_PASSTHRU: driver error %04Xh", status)
	}
	return errAIXNoStatus
}

var (
	aixDiskRE = regexp.MustCompile(`^hdisk\d+$`)
	aixNVMeRE = regexp.MustCompile(`^nvme\d+$`)
)

// aixSMARTNode returns the device node that takes pass-through commands for
// a disk: the raw disk, or the controller for a disk whose adapter is an
// NVMe controller, since NVME_PASSTHRU sends admin commands only there.
// Optical drives are left out.
func aixSMARTNode(dev, disk, adapter string) (path string, nvme, ok bool) {
	if !aixDiskRE.MatchString(disk) {
		return "", false, false
	}
	if aixNVMeRE.MatchString(adapter) {
		return filepath.Join(dev, adapter), true, true
	}
	return filepath.Join(dev, "r"+disk), false, true
}
