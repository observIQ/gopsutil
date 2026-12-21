// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && amd64

package disk

import (
	"context"
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// OpenBSD only allows system calls from libc. ioctl(2) is reached the way
// golang.org/x/sys/unix does it, through the runtime's syscall.syscall and
// an assembly trampoline (smart_openbsd_amd64.s), as mem/swapctl_openbsd.go
// does for swapctl.

// Implemented in the runtime package (runtime/sys_openbsd3.go).
//
//go:linkname syscallSyscall syscall.syscall
func syscallSyscall(fn, a1, a2, a3 uintptr) (r1, r2 uintptr, err syscall.Errno)

var libcIoctlTrampolineAddr uintptr

//go:cgo_import_dynamic libc_ioctl ioctl "libc.so"

func bsdIoctl(fd int, req uint64, arg []byte) error {
	_, _, errno := syscallSyscall(libcIoctlTrampolineAddr, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(&arg[0])))
	runtime.KeepAlive(arg)
	if errno != 0 {
		return bsdErrno(unix.Errno(errno))
	}
	return nil
}

// obsdNVMe sends admin commands with NVME_PASSTHROUGH_CMD on the sd(4)
// node of an NVMe namespace.
type obsdNVMe struct{ fd int }

func (d obsdNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	var pin runtime.Pinner
	defer pin.Unpin()
	st := make([]byte, obsdSizeofNVMePTStatus)
	b, err := obsdEncodeNVMePT(cmd, bsdDataAddr(&pin, data), len(data), bsdDataAddr(&pin, st))
	if err != nil {
		return err
	}
	if err := bsdIoctl(d.fd, obsdNVMePassthroughCmd, b); err != nil {
		return err
	}
	return nvmeStatusErr(obsdDecodePTStatus(st))
}

type obsdSMARTDev struct {
	nbsdDisk
	dev string
}

func (d obsdSMARTDev) read(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
	// SCIOCCOMMAND with ATA PASS-THROUGH and ATAIOCCOMMAND need a
	// write-capable open. Only the read-only commands on the allowlist
	// are ever sent.
	fd, err := bsdOpen(d.dev+"/r"+d.name+"c", unix.O_RDWR)
	if err != nil {
		return SMARTRawStat{}, err
	}
	defer unix.Close(fd)
	if d.kind == fbsdDiskATA {
		return readATA(ctx, nbsdATA{fd: fd, timeout: opts.timeout}, opts)
	}
	// NVMe namespaces attach as sd(4). nvme(4) answers
	// NVME_PASSTHROUGH_CMD; every other adapter, and nvme(4) before
	// OpenBSD 7.6, answers ENOTTY, and the disk is read as SCSI.
	r, err := readNVMe(ctx, obsdNVMe{fd: fd}, opts)
	if err == nil || !errors.Is(err, ErrSMARTNotSupported) {
		return r, err
	}
	return readSCSIDevice(ctx, bsdSCSI{fd: fd, timeout: opts.timeout}, opts)
}

// SMARTRawWithContext is SMARTRaw with a context.
//
// On OpenBSD, the disks are taken from hw.disknames. SATA disks behind
// ahci(4) and SAS disks are sd(4) and are read with SCIOCCOMMAND (ATA
// PASS-THROUGH for ATA disks); legacy wd(4) disks with ATAIOCCOMMAND.
// NVMe namespaces are sd(4) disks read with NVME_PASSTHROUGH_CMD, which
// OpenBSD has since 7.6. All of these need root.
func SMARTRawWithContext(ctx context.Context, names ...string) (map[string]SMARTRawStat, error) {
	dn, err := unix.Sysctl("hw.disknames")
	if err != nil {
		return map[string]SMARTRawStat{}, err
	}
	dev := common.HostDevWithContext(ctx)
	disks := obsdDiskList(dn)
	targets := make([]smartTarget, 0, len(disks))
	for _, d := range disks {
		sd := obsdSMARTDev{nbsdDisk: d, dev: dev}
		targets = append(targets, smartTarget{name: d.name, device: dev + "/" + d.name, read: sd.read})
	}
	return smartCollect(ctx, names, targets)
}
