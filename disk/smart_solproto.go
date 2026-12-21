// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// illumos and Solaris pass-through encoding, kept free of build tags so it
// is tested on every platform. Offsets were printed by a C program against
// the OmniOS r151060 amd64 headers (sys/scsi/impl/uscsi.h, sys/nvme.h).

const (
	solUSCSICMD       = 1225 // USCSIIOC | 201
	solSizeofUscsiCmd = 64

	solUSCSISilent   = 0x1
	solUSCSIDiagnose = 0x2
	solUSCSIIsolate  = 0x4
	solUSCSIRead     = 0x8
	solUSCSIRqenable = 0x10000
)

// solEncodeUscsi builds struct uscsi_cmd. The timeout is in seconds.
// USCSI_DIAGNOSE and USCSI_ISOLATE keep sd(4D) from retrying or taking
// recovery actions on our behalf.
func solEncodeUscsi(cdb uint64, cdbLen int, data uint64, dataLen int, rq uint64, rqLen, timeout int) []byte {
	b := make([]byte, solSizeofUscsiCmd)
	le := binary.LittleEndian
	flags := uint32(solUSCSISilent | solUSCSIDiagnose | solUSCSIIsolate | solUSCSIRqenable)
	if dataLen > 0 {
		flags |= solUSCSIRead
	}
	le.PutUint32(b[0:], flags)
	le.PutUint16(b[6:], uint16(timeout))
	le.PutUint64(b[8:], cdb)
	le.PutUint64(b[16:], data)
	le.PutUint64(b[24:], uint64(dataLen))
	b[40] = uint8(cdbLen)
	b[41] = uint8(rqLen)
	le.PutUint64(b[48:], rq)
	return b
}

// solDecodeUscsi reads the result of USCSICMD. sd(4D) fails the ioctl with
// EIO when the SCSI status is not GOOD; the status is then in
// uscsi_status and, with USCSI_RQENABLE, the sense data in uscsi_rqbuf.
func solDecodeUscsi(b, rq []byte, failed bool) (scsiResult, error) {
	status := b[4]
	if !failed {
		return scsiResult{status: status}, nil
	}
	if status == scsiStatusGood {
		return scsiResult{}, errors.New("USCSICMD failed without a SCSI status")
	}
	n := len(rq) - int(b[43])
	if n < 0 || b[42] != scsiStatusGood {
		n = 0
	}
	return scsiResult{status: status, sense: append([]byte(nil), rq[:n]...)}, nil
}

// illumos nvme(4D) ioctls on the controller's devctl minor node.
const (
	ilNVMeIOC           = 'N'<<24 | 'V'<<16 | 'M'<<8
	ilNVMeIOCIdentify   = ilNVMeIOC | 1
	ilNVMeIOCGetLogpage = ilNVMeIOC | 2

	ilSizeofIdentify = 32
	ilSizeofLogpage  = 64

	// nvme_ioctl_errno_t values.
	ilNVMeECtrlError    = 1
	ilNVMeEUnknownLog   = 13
	ilNVMeEUnsupLog     = 14
	ilNVMeERAEUnsup     = 26
	ilNVMeERAEUnuse     = 30
	ilNVMeEUnknownIdent = 35
	ilNVMeEUnsupIdent   = 36
)

// errILNVMeRAEUnsupported reports a controller older than NVMe 1.3, which
// has no Retain Asynchronous Event bit; the read is retried without it.
var errILNVMeRAEUnsupported = errors.New("controller does not support RAE")

// ilEncodeNVMe converts an allowed admin command to the nvme(4D) ioctl
// that runs it: nvme_ioctl_identify_t or nvme_ioctl_get_logpage_t.
func ilEncodeNVMe(c nvmeAdminCommand, data uint64, rae bool) (uint64, []byte, error) {
	if err := c.checkAllowed(); err != nil {
		return 0, nil, err
	}
	le := binary.LittleEndian
	if c.Opcode == nvmeAdminIdentify {
		b := make([]byte, ilSizeofIdentify)
		le.PutUint32(b[0:], c.NSID)
		le.PutUint32(b[16:], c.CDW10&0xFF)
		le.PutUint64(b[24:], data)
		return ilNVMeIOCIdentify, b, nil
	}
	b := make([]byte, ilSizeofLogpage)
	le.PutUint32(b[0:], c.NSID)
	le.PutUint32(b[20:], c.CDW10&0xFF)
	if rae && c.CDW10&nvmeRAE != 0 {
		le.PutUint32(b[32:], 1)
	}
	le.PutUint64(b[40:], uint64(c.CDW10>>16+1)*4)
	le.PutUint64(b[56:], data)
	return ilNVMeIOCGetLogpage, b, nil
}

// ilDecodeNVMeErr reads nvme_ioctl_common_t at the start of every nvme(4D)
// ioctl argument.
func ilDecodeNVMeErr(b []byte) error {
	le := binary.LittleEndian
	switch e := le.Uint32(b[4:]); e {
	case 0:
		return nil
	case ilNVMeECtrlError:
		return nvmeStatusErr(le.Uint32(b[8:])&0x7<<8 | le.Uint32(b[12:])&0xFF)
	case ilNVMeEUnknownLog, ilNVMeEUnsupLog, ilNVMeEUnknownIdent, ilNVMeEUnsupIdent:
		return fmt.Errorf("%w (nvme ioctl error %d)", ErrSMARTNotSupported, e)
	case ilNVMeERAEUnsup, ilNVMeERAEUnuse:
		return errILNVMeRAEUnsupported
	default:
		return fmt.Errorf("nvme ioctl error %d", e)
	}
}

var solDiskRE = regexp.MustCompile(`^(c\d+(?:t[0-9A-Fa-f]+)?d\d+)(?:[sp]\d+)?$`)

// solDiskList reduces /dev/rdsk entries (cXtYdZ with a slice or partition
// suffix) to disk names.
func solDiskList(entries []string) []string {
	seen := map[string]bool{}
	var disks []string
	for _, e := range entries {
		m := solDiskRE.FindStringSubmatch(e)
		if len(m) < 2 || seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		disks = append(disks, m[1])
	}
	sort.Strings(disks)
	return disks
}

// ilNVMeController maps the /devices target of a disk's raw node to the
// devctl minor node of its nvme(4D) controller. NVMe namespaces are
// blkdev(4D) children of the controller.
func ilNVMeController(link string) (string, bool) {
	dir, leaf := path.Split(link)
	if !strings.HasPrefix(leaf, "blkdev@") {
		return "", false
	}
	dir = strings.TrimSuffix(dir, "/")
	if i := strings.Index(dir, "/devices/"); i >= 0 {
		dir = dir[i:]
	}
	return dir + ":devctl", true
}

// solRawPath returns the raw node that addresses the whole disk: p0 on
// x86, s2 (the backup slice) otherwise. It reports false when neither
// resolves, as for the links of a disk that has been removed.
func solRawPath(rdsk, name string) (string, bool) {
	for _, suffix := range []string{"p0", "s2"} {
		p := filepath.Join(rdsk, name+suffix)
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}
