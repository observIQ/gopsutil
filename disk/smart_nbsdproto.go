// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// NetBSD (and, for struct scsireq, OpenBSD) pass-through encoding, kept
// free of build tags so it is tested on every platform. Offsets and ioctl
// numbers were printed by a C program against the NetBSD 11.1 amd64
// headers (sys/ataio.h, sys/scsiio.h, sys/drvctlio.h, dev/ic/nvmeio.h).
// The structs use only naturally aligned fields, so arm64 has the same
// layout. 32-bit ports differ and are not supported.

const (
	nbsdATAIOCCommand      = 3223867656 // _IOWR('Q', 8, struct atareq)
	bsdSCIOCCommand        = 3229110529 // _IOWR('Q', 1, struct scsireq)
	nbsdDRVListDev         = 3223340159 // _IOWR('D', 127, struct devlistargs)
	nbsdNVMePassthroughCmd = 3228069376 // _IOWR('n', 0, struct nvme_pt_command)

	nbsdSizeofAtareq = 40
	nbsdATACmdRead   = 0x01
	nbsdATACmdRegs   = 0x04 // ATACMD_READREG
	nbsdATACmdOK     = 0x00
	nbsdATACmdError  = 0x02

	bsdSizeofScsireq = 120
	bsdSenseBufLen   = 48
	bsdSCCmdRead     = 0x01
	bsdSCCmdOK       = 0x00
	bsdSCCmdSense    = 0x03

	nbsdSizeofDevList = 32
	nbsdDevNameLen    = 16
)

type nbsdDisk struct {
	name string
	kind fbsdDiskKind
}

// nbsdEncodeAtareq builds struct atareq for ATAIOCCOMMAND on a wd(4) raw
// partition. atareq carries 28-bit registers only, so 48-bit commands are
// not supported; readATA then reads the Device Statistics log with SMART
// READ LOG.
func nbsdEncodeAtareq(c ataCommand, data uint64, dataLen int, timeoutMS uint32) ([]byte, error) {
	if err := c.checkAllowed(); err != nil {
		return nil, err
	}
	if c.Ext {
		return nil, fmt.Errorf("ATAIOCCOMMAND has no 48-bit registers: %w", ErrSMARTNotSupported)
	}
	b := make([]byte, nbsdSizeofAtareq)
	le := binary.LittleEndian
	flags := uint64(nbsdATACmdRegs)
	if dataLen > 0 {
		flags |= nbsdATACmdRead
	}
	le.PutUint64(b[0:], flags)
	b[8] = c.Command
	b[9] = c.Features
	b[10] = uint8(c.Count)
	b[11] = uint8(c.LBA)
	b[12] = c.Device | uint8(c.LBA>>24)&0x0F
	le.PutUint16(b[14:], uint16(c.LBA>>8))
	le.PutUint64(b[16:], data)
	le.PutUint64(b[24:], uint64(dataLen))
	le.PutUint32(b[32:], timeoutMS)
	return b, nil
}

// nbsdDecodeAtareq reads the result of ATAIOCCOMMAND. With ATACMD_READREG
// wd(4) writes the status register to command, the error register to
// error, and the output LBA back to sec_num, cylinder and head.
func nbsdDecodeAtareq(b []byte, cmd uint8) (ataRegisters, error) {
	regs := ataRegisters{
		Status: b[8],
		Error:  b[37],
		Count:  uint16(b[10]),
		Device: b[12] & 0xF0,
		LBA:    uint64(b[11]) | uint64(binary.LittleEndian.Uint16(b[14:]))<<8 | uint64(b[12]&0x0F)<<24,
	}
	switch b[36] {
	case nbsdATACmdOK:
		return regs, nil
	case nbsdATACmdError:
		if regs.Error&ataErrorAbrt != 0 {
			return regs, fmt.Errorf("ATA command %02Xh aborted: %w", cmd, ErrSMARTNotSupported)
		}
		return regs, fmt.Errorf("ATA command %02Xh failed, error register %02Xh", cmd, regs.Error)
	}
	return regs, fmt.Errorf("ATA command %02Xh: ATAIOCCOMMAND status %d", cmd, b[36])
}

// bsdEncodeScsireq builds struct scsireq for SCIOCCOMMAND. NetBSD and
// OpenBSD share the definition.
func bsdEncodeScsireq(cdb []byte, data uint64, dataLen int, timeoutMS uint32) []byte {
	b := make([]byte, bsdSizeofScsireq)
	le := binary.LittleEndian
	if dataLen > 0 {
		le.PutUint64(b[0:], bsdSCCmdRead)
	}
	le.PutUint64(b[8:], uint64(timeoutMS))
	copy(b[16:32], cdb)
	b[32] = uint8(len(cdb))
	le.PutUint64(b[40:], data)
	le.PutUint64(b[48:], uint64(dataLen))
	b[112] = bsdSenseBufLen
	return b
}

func bsdDecodeScsireq(b []byte) (scsiResult, error) {
	switch b[115] {
	case bsdSCCmdOK:
		return scsiResult{status: scsiStatusGood}, nil
	case bsdSCCmdSense:
		n := int(b[113])
		if n > bsdSenseBufLen {
			n = bsdSenseBufLen
		}
		status := b[114]
		if status == scsiStatusGood {
			status = scsiStatusCheckCondition
		}
		return scsiResult{status: status, sense: append([]byte(nil), b[64:64+n]...)}, nil
	}
	return scsiResult{}, fmt.Errorf("SCIOCCOMMAND status %d", b[115])
}

// nbsdEncodeDevList builds struct devlistargs for DRVLISTDEV on
// /dev/drvctl, which lists the children of a device, such as the ld(4)
// disks of an nvme(4) controller.
func nbsdEncodeDevList(name string, children uint64, n int) []byte {
	b := make([]byte, nbsdSizeofDevList)
	copy(b[:nbsdDevNameLen-1], name)
	binary.LittleEndian.PutUint64(b[16:], children)
	binary.LittleEndian.PutUint64(b[24:], uint64(n))
	return b
}

func nbsdDecodeDevList(b, names []byte) []string {
	n := int(binary.LittleEndian.Uint64(b[24:]))
	if n > len(names)/nbsdDevNameLen {
		n = len(names) / nbsdDevNameLen
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, cString(names[i*nbsdDevNameLen:(i+1)*nbsdDevNameLen]))
	}
	return out
}

// nbsdDiskList parses hw.disknames and keeps the disks that can carry
// health data: wd(4) ATA disks, sd(4) SCSI disks and ld(4) disks, which
// are NVMe namespaces when their parent is nvme(4).
func nbsdDiskList(disknames string) []nbsdDisk {
	var disks []nbsdDisk
	for _, name := range strings.Fields(disknames) {
		var kind fbsdDiskKind
		switch strings.TrimRight(name, "0123456789") {
		case "wd":
			kind = fbsdDiskATA
		case "sd":
			kind = fbsdDiskSCSI
		case "ld":
			kind = fbsdDiskNVMe
		default:
			continue
		}
		disks = append(disks, nbsdDisk{name: name, kind: kind})
	}
	sort.Slice(disks, func(i, j int) bool { return disks[i].name < disks[j].name })
	return disks
}
