// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd && amd64

package disk

import (
	"context"
	"fmt"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// nbsdMaxNVMe bounds the nvme(4) controllers searched for an ld(4) parent.
const nbsdMaxNVMe = 32

// nbsdNVMe sends admin commands with NVME_PASSTHROUGH_CMD to an nvme(4)
// controller node. NetBSD's struct nvme_pt_command matches FreeBSD's
// amd64 layout in every field used here.
type nbsdNVMe struct{ fd int }

func (d nbsdNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	if err := cmd.checkAllowed(); err != nil {
		return err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	l := fbsdLayoutAMD64
	pt := l.encodeNVMePT(cmd, bsdDataAddr(&pin, data), len(data))
	if err := bsdIoctl(d.fd, nbsdNVMePassthroughCmd, pt); err != nil {
		return err
	}
	return nvmeStatusErr(l.decodeNVMePTStatus(pt))
}

// nbsdNVMeParent finds the nvme(4) controller whose child is the ld(4)
// disk, with DRVLISTDEV on /dev/drvctl.
func nbsdNVMeParent(dev, ld string) (string, error) {
	fd, err := bsdOpen(dev+"/drvctl", unix.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	names := make([]byte, 64*nbsdDevNameLen)
	var pin runtime.Pinner
	defer pin.Unpin()
	addr := bsdDataAddr(&pin, names)
	for i := 0; i < nbsdMaxNVMe; i++ {
		ctrl := "nvme" + strconv.Itoa(i)
		b := nbsdEncodeDevList(ctrl, addr, len(names)/nbsdDevNameLen)
		if err := bsdIoctl(fd, nbsdDRVListDev, b); err != nil {
			continue
		}
		for _, c := range nbsdDecodeDevList(b, names) {
			if c == ld {
				return ctrl, nil
			}
		}
	}
	return "", fmt.Errorf("%s has no nvme(4) parent: %w", ld, ErrSMARTNotSupported)
}

type nbsdSMARTDev struct {
	nbsdDisk
	dev     string
	rawPart string
}

func (d nbsdSMARTDev) read(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
	if d.kind == fbsdDiskNVMe {
		ctrl, err := nbsdNVMeParent(d.dev, d.name)
		if err != nil {
			return SMARTRawStat{}, err
		}
		fd, err := bsdOpen(d.dev+"/"+ctrl, unix.O_RDWR)
		if err != nil {
			return SMARTRawStat{}, err
		}
		defer unix.Close(fd)
		return readNVMe(ctx, nbsdNVMe{fd: fd}, opts)
	}
	// ATAIOCCOMMAND and SCIOCCOMMAND need a write-capable open. Only the
	// read-only commands on the allowlist are ever sent.
	fd, err := bsdOpen(d.dev+"/r"+d.name+d.rawPart, unix.O_RDWR)
	if err != nil {
		return SMARTRawStat{}, err
	}
	defer unix.Close(fd)
	if d.kind == fbsdDiskATA {
		return readATA(ctx, nbsdATA{fd: fd, timeout: opts.timeout}, opts)
	}
	return readSCSIDevice(ctx, bsdSCSI{fd: fd, timeout: opts.timeout}, opts)
}

// SMARTRawWithContext is SMARTRaw with a context.
//
// On NetBSD, the disks are taken from hw.disknames. wd(4) disks are read
// with ATAIOCCOMMAND and sd(4) disks with SCIOCCOMMAND on the raw
// partition. ld(4) disks attached to nvme(4) are read with
// NVME_PASSTHROUGH_CMD on the controller. All of these need root.
func SMARTRawWithContext(ctx context.Context, names ...string) (map[string]SMARTRawStat, error) {
	dn, err := unix.Sysctl("hw.disknames")
	if err != nil {
		return map[string]SMARTRawStat{}, err
	}
	rp, err := unix.SysctlUint32("kern.rawpartition")
	if err != nil {
		return map[string]SMARTRawStat{}, err
	}
	dev := common.HostDevWithContext(ctx)
	disks := nbsdDiskList(dn)
	targets := make([]smartTarget, 0, len(disks))
	for _, d := range disks {
		sd := nbsdSMARTDev{nbsdDisk: d, dev: dev, rawPart: string(rune('a' + rp))}
		targets = append(targets, smartTarget{name: d.name, device: dev + "/" + d.name, read: sd.read})
	}
	return smartCollect(ctx, names, targets)
}
