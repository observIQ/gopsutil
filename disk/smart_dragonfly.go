// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly && amd64

package disk

import (
	"context"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

var fbsdLayoutNative = fbsdLayoutDragonFly

// dflyNVMe reads log pages through NVMEIOCGETLOG on an nvme(4) disk node.
// DragonFly has no Identify ioctl, so model, serial and firmware stay
// empty for NVMe.
type dflyNVMe struct{ fd int }

func (d dflyNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	b, err := dflyEncodeGetLog(cmd, len(data))
	if err != nil {
		return err
	}
	if err := bsdIoctl(d.fd, dflyNVMeIOCGetLog, b); err != nil {
		return err
	}
	return dflyDecodeGetLog(b, data)
}

func (d fbsdSMARTDev) read(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
	if d.kind == fbsdDiskNVMe {
		fd, err := bsdOpen(d.dev+"/"+d.name, unix.O_RDONLY)
		if err != nil {
			return SMARTRawStat{}, err
		}
		defer unix.Close(fd)
		return readNVMe(ctx, dflyNVMe{fd: fd}, opts)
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
	return readSCSIDevice(ctx, fbsdCAM{fd: fd, timeout: opts.timeout}, opts)
}

// SMARTRawWithContext is SMARTRaw with a context.
//
// On DragonFly, the disks are taken from kern.disks. SATA disks behind
// ahci(4) and SAS disks are da(4) and are read with XPT_SCSI_IO through
// their pass(4) device (ATA PASS-THROUGH for ATA disks), which needs
// root. NVMe disks are read with NVMEIOCGETLOG, which also needs root.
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
