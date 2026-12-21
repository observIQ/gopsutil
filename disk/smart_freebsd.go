// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && (amd64 || 386 || arm64 || arm)

package disk

import (
	"context"
	"runtime"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

type fbsdNVMe struct{ fd int }

func (d fbsdNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	if err := cmd.checkAllowed(); err != nil {
		return err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	l := fbsdLayoutNative
	pt := l.encodeNVMePT(cmd, bsdDataAddr(&pin, data), len(data))
	if err := bsdIoctl(d.fd, l.nvmePassthroughCmd, pt); err != nil {
		return err
	}
	return nvmeStatusErr(l.decodeNVMePTStatus(pt))
}

// nvd(4) namespace.
func fbsdController(path string) (string, error) {
	fd, err := bsdOpen(path, unix.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	b := make([]byte, fbsdSizeofNVMeGetNSID)
	if err := bsdIoctl(fd, fbsdNVMeGetNSID, b); err != nil {
		return "", err
	}
	return fbsdDecodeGetNSID(b)
}

func (d fbsdSMARTDev) read(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
	path := d.dev + "/" + d.name
	if d.kind == fbsdDiskNVMe {
		ctrl, err := fbsdController(path)
		if err != nil {
			return SMARTRawStat{}, err
		}
		fd, err := bsdOpen(d.dev+"/"+ctrl, unix.O_RDONLY)
		if err != nil {
			return SMARTRawStat{}, err
		}
		defer unix.Close(fd)
		return readNVMe(ctx, fbsdNVMe{fd: fd}, opts)
	}
	pass, err := d.passDevice()
	if err != nil {
		return SMARTRawStat{}, err
	}
	// pass(4) only opens read-write. Only the read-only commands on the
	// allowlist are ever sent through it.
	fd, err := bsdOpen(d.dev+"/"+pass, unix.O_RDWR)
	if err != nil {
		return SMARTRawStat{}, err
	}
	defer unix.Close(fd)
	cam := fbsdCAM{fd: fd, timeout: opts.timeout}
	if d.kind == fbsdDiskATA {
		return readATA(ctx, cam, opts)
	}
	return readSCSIDevice(ctx, cam, opts)
}

// SMARTRawWithContext is SMARTRaw with a context.
//
// On FreeBSD, the disks are taken from kern.disks. ada(4) disks are read
// with XPT_ATA_IO and da(4) disks with XPT_SCSI_IO (ATA disks behind SAS
// or USB bridges through ATA PASS-THROUGH), both through the pass(4)
// device, which needs root. NVMe namespaces (nda(4), nvd(4)) are read
// with NVME_PASSTHROUGH_CMD on their controller node, which also needs
// root.
func SMARTRawWithContext(ctx context.Context, names ...string) (map[string]SMARTRawStat, error) {
	kd, err := unix.Sysctl("kern.disks")
	if err != nil {
		return map[string]SMARTRawStat{}, err
	}
	dev := common.HostDevWithContext(ctx)
	disks := fbsdDiskList(kd)
	targets := make([]smartTarget, 0, len(disks))
	for _, d := range disks {
		sd := fbsdSMARTDev{fbsdDisk: d, dev: dev}
		targets = append(targets, smartTarget{name: d.name, device: dev + "/" + d.name, read: sd.read})
	}
	return smartCollect(ctx, names, targets)
}
