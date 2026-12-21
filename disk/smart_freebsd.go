// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && (amd64 || 386 || arm64 || arm)

package disk

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// fbsdErrno maps an ioctl or open error. Permission errors keep matching
// os.ErrPermission; "this node has no such ioctl" becomes
// ErrSMARTNotSupported.
func fbsdErrno(err error) error {
	if err == nil {
		return nil
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		switch errno {
		case unix.ENOTTY, unix.EINVAL, unix.EOPNOTSUPP, unix.ENODEV, unix.ENXIO:
			return fmt.Errorf("%w (%w)", ErrSMARTNotSupported, errno)
		}
	}
	return err
}

func fbsdOpen(path string, mode int) (int, error) {
	fd, err := unix.Open(path, mode|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return fd, nil
}

func fbsdIoctl(fd int, req uint64, arg []byte) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(&arg[0]))); errno != 0 {
		return fbsdErrno(errno)
	}
	return nil
}

// fbsdCAM sends CCBs to a pass(4) device.
type fbsdCAM struct {
	fd      int
	timeout time.Duration
}

func fbsdDataAddr(pin *runtime.Pinner, data []byte) uint64 {
	if len(data) == 0 {
		return 0
	}
	pin.Pin(&data[0])
	return uint64(uintptr(unsafe.Pointer(&data[0])))
}

func (d fbsdCAM) execSCSI(_ context.Context, cdb, data []byte) (scsiResult, error) {
	if err := checkSCSICDBAllowed(cdb); err != nil {
		return scsiResult{}, err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	l := fbsdLayoutNative
	ccb := l.encodeSCSIIO(cdb, fbsdDataAddr(&pin, data), len(data), uint32(d.timeout.Milliseconds()))
	if err := fbsdIoctl(d.fd, l.camIOCommand, ccb); err != nil {
		return scsiResult{}, err
	}
	st, res := l.decodeSCSIIO(ccb)
	switch st & fbsdCAMStatusMask {
	case fbsdCAMReqCmp, fbsdCAMSCSIStatusError:
		return res, nil
	}
	return scsiResult{}, fbsdSCSIResultErr(st, res)
}

func (d fbsdCAM) execATA(_ context.Context, cmd ataCommand, data []byte) (ataRegisters, error) {
	if err := cmd.checkAllowed(); err != nil {
		return ataRegisters{}, err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	l := fbsdLayoutNative
	ccb := l.encodeATAIO(cmd, fbsdDataAddr(&pin, data), len(data), uint32(d.timeout.Milliseconds()))
	if err := fbsdIoctl(d.fd, l.camIOCommand, ccb); err != nil {
		return ataRegisters{}, err
	}
	st, regs := l.decodeATAIO(ccb)
	return regs, fbsdATAResultErr(st, regs, cmd.Command)
}

// fbsdNVMe sends admin commands to an NVMe controller node (/dev/nvmeN).
type fbsdNVMe struct{ fd int }

func (d fbsdNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	if err := cmd.checkAllowed(); err != nil {
		return err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	l := fbsdLayoutNative
	pt := l.encodeNVMePT(cmd, fbsdDataAddr(&pin, data), len(data))
	if err := fbsdIoctl(d.fd, l.nvmePassthroughCmd, pt); err != nil {
		return err
	}
	return nvmeStatusErr(l.decodeNVMePTStatus(pt))
}

type fbsdSMARTDev struct {
	fbsdDisk
	dev string // /dev directory
}

// passDevice asks xpt(4) for the pass(4) device on the same CAM path as
// the disk. xpt(4) only opens read-write; the request is a lookup.
func (d fbsdSMARTDev) passDevice() (string, error) {
	l := fbsdLayoutNative
	ccb, err := l.encodeGetPassthru(d.name)
	if err != nil {
		return "", fmt.Errorf("%w: %w", err, ErrSMARTNotSupported)
	}
	fd, err := fbsdOpen(d.dev+"/xpt0", unix.O_RDWR)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	if err := fbsdIoctl(fd, l.camGetPassthru, ccb); err != nil {
		if errors.Is(err, unix.ENOENT) {
			// Not a CAM disk, such as vtbd(4) or mmcsd(4).
			return "", fmt.Errorf("no pass(4) device for %s: %w", d.name, ErrSMARTNotSupported)
		}
		return "", fmt.Errorf("CAMGETPASSTHRU: %w", err)
	}
	return l.decodeGetPassthru(ccb)
}

// fbsdController returns the NVMe controller node behind an nda(4) or
// nvd(4) namespace.
func fbsdController(path string) (string, error) {
	fd, err := fbsdOpen(path, unix.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	b := make([]byte, fbsdSizeofNVMeGetNSID)
	if err := fbsdIoctl(fd, fbsdNVMeGetNSID, b); err != nil {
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
		fd, err := fbsdOpen(d.dev+"/"+ctrl, unix.O_RDONLY)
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
	fd, err := fbsdOpen(d.dev+"/"+pass, unix.O_RDWR)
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
