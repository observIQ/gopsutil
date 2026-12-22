// SPDX-License-Identifier: BSD-3-Clause
//go:build aix

package disk

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// aixIoctl passes the address of arg, pinned for the call, as the ioctl
// argument.
func aixIoctl(fd, req int, arg []byte) error {
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&arg[0])
	// ioctl(2) takes the address of the pinned buffer.
	return unix.IoctlSetInt(fd, req, int(uintptr(unsafe.Pointer(&arg[0]))))
}

func aixTimeoutSeconds(d time.Duration) int {
	return max(1, int(d.Seconds()))
}

// aixSCSI sends CDBs with DK_PASSTHRU to a raw disk.
type aixSCSI struct {
	fd      int
	timeout time.Duration
}

func (d aixSCSI) execSCSI(_ context.Context, cdb, data []byte) (scsiResult, error) {
	if err := checkSCSICDBAllowed(cdb); err != nil {
		return scsiResult{}, err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	sense := make([]byte, 32)
	b := aixEncodeScPassthru(cdb, bsdDataAddr(&pin, data), len(data), bsdDataAddr(&pin, sense), len(sense), aixTimeoutSeconds(d.timeout))
	ioErr := aixIoctl(d.fd, aixDKPassthru, b)
	r, err := aixDecodeScPassthru(b, sense, ioErr != nil)
	if errors.Is(err, errAIXNoStatus) {
		return scsiResult{}, bsdErrno(ioErr)
	}
	return r, err
}

// aixNVMe sends admin commands with NVME_PASSTHRU to a controller.
type aixNVMe struct {
	fd      int
	timeout time.Duration
}

func (d aixNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	var pin runtime.Pinner
	defer pin.Unpin()
	b, err := aixEncodeNVMe(cmd, bsdDataAddr(&pin, data), len(data), aixTimeoutSeconds(d.timeout))
	if err != nil {
		return err
	}
	ioErr := aixIoctl(d.fd, aixNVMePassthru, b)
	err = aixDecodeNVMe(b, ioErr != nil)
	if errors.Is(err, errAIXNoStatus) {
		return bsdErrno(ioErr)
	}
	return err
}

type aixSMARTDev struct {
	path string
	nvme bool
}

func (d aixSMARTDev) read(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
	fd, err := bsdOpen(d.path, unix.O_RDONLY)
	if err != nil {
		return SMARTRawStat{}, err
	}
	defer unix.Close(fd)
	if d.nvme {
		return readNVMe(ctx, aixNVMe{fd: fd, timeout: opts.timeout}, opts)
	}
	return readSCSIDevice(ctx, aixSCSI{fd: fd, timeout: opts.timeout}, opts)
}

// SMARTRawWithContext is SMARTRaw with a context.
//
// On AIX, the hdisk devices are taken from perfstat. SCSI and SAS disks,
// and SATA disks behind an adapter with a SAT layer, are read with
// DK_PASSTHRU on the raw disk. NVMe disks are read with NVME_PASSTHRU on
// their controller. Both need root. A virtual SCSI disk has no health
// data, and returns ErrSMARTNotSupported.
func SMARTRawWithContext(ctx context.Context, names ...string) (map[string]SMARTRawStat, error) {
	disks, err := common.PerfstatDiskStats()
	if err != nil {
		return map[string]SMARTRawStat{}, err
	}
	dev := common.HostDevWithContext(ctx)
	targets := make([]smartTarget, 0, len(disks))
	for i := range disks {
		name := common.CString(disks[i].Name[:])
		path, nvme, ok := aixSMARTNode(dev, name, common.CString(disks[i].Adapter[:]))
		if !ok {
			continue
		}
		targets = append(targets, smartTarget{name: name, device: filepath.Join(dev, name), read: aixSMARTDev{path: path, nvme: nvme}.read})
	}
	return smartCollect(ctx, names, targets)
}
