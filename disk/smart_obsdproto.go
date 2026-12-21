// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"sort"
	"strings"
)

// OpenBSD NVMe pass-through encoding, kept free of build tags so it is
// tested on every platform. Offsets were printed by a C program against
// the OpenBSD 8.0 amd64 headers (dev/ic/nvmeio.h, dev/biovar.h).
// NVME_PASSTHROUGH_CMD exists since OpenBSD 7.6; nvme(4) answers it on an
// sd(4) node of the controller and allows only Identify, Get Log Page and
// Self-test.

const (
	obsdNVMePassthroughCmd = 3271060992 // _IOWR('n', 0, struct nvme_pt_cmd)
	obsdSizeofNVMePTCmd    = 760
	obsdSizeofNVMePTStatus = 20
)

// obsdEncodeNVMePT builds struct nvme_pt_cmd: a struct bio, then the
// opcode, NSID and CDW10-15, then the status and data buffer addresses.
func obsdEncodeNVMePT(c nvmeAdminCommand, data uint64, dataLen int, status uint64) ([]byte, error) {
	if err := c.checkAllowed(); err != nil {
		return nil, err
	}
	b := make([]byte, obsdSizeofNVMePTCmd)
	le := binary.LittleEndian
	b[696] = c.Opcode
	le.PutUint32(b[700:], c.NSID)
	for i, v := range []uint32{c.CDW10, c.CDW11, c.CDW12, c.CDW13, c.CDW14, c.CDW15} {
		le.PutUint32(b[704+4*i:], v)
	}
	le.PutUint64(b[728:], status)
	le.PutUint32(b[736:], obsdSizeofNVMePTStatus)
	le.PutUint64(b[744:], data)
	le.PutUint32(b[752:], uint32(dataLen))
	return b, nil
}

// obsdDecodePTStatus converts ps_flags of struct nvme_pt_status (the
// completion status word: SC in bits 8:1, SCT in bits 11:9) to the
// SCT<<8|SC form nvmeStatusErr takes.
func obsdDecodePTStatus(st []byte) uint32 {
	f := binary.LittleEndian.Uint32(st[8:])
	return (f>>9&0x7)<<8 | f>>1&0xFF
}

// obsdDiskList parses hw.disknames ("sd0:duid,cd0:,...") and keeps sd(4)
// and wd(4) disks. NVMe namespaces are sd(4) disks too.
func obsdDiskList(disknames string) []nbsdDisk {
	var disks []nbsdDisk
	for _, e := range strings.Split(disknames, ",") {
		name, _, _ := strings.Cut(e, ":")
		var kind fbsdDiskKind
		switch strings.TrimRight(name, "0123456789") {
		case "sd":
			kind = fbsdDiskSCSI
		case "wd":
			kind = fbsdDiskATA
		default:
			continue
		}
		disks = append(disks, nbsdDisk{name: name, kind: kind})
	}
	sort.Slice(disks, func(i, j int) bool { return disks[i].name < disks[j].name })
	return disks
}
