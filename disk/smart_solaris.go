// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris && amd64

package disk

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// solIoctl passes the address of arg, pinned for the call, as the ioctl
// argument.
func solIoctl(fd int, req uint64, arg []byte) error {
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&arg[0])
	// ioctl(2) takes the address of the pinned buffer.
	return unix.IoctlSetInt(fd, int(req), int(uintptr(unsafe.Pointer(&arg[0]))))
}

// solSCSI sends CDBs with USCSICMD to an sd(4D) disk.
type solSCSI struct {
	fd      int
	timeout time.Duration
}

func (d solSCSI) execSCSI(_ context.Context, cdb, data []byte) (scsiResult, error) {
	if err := checkSCSICDBAllowed(cdb); err != nil {
		return scsiResult{}, err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	cdbBuf := append([]byte(nil), cdb...)
	rq := make([]byte, 32)
	timeout := int(d.timeout.Seconds())
	if timeout < 1 {
		timeout = 1
	}
	b := solEncodeUscsi(bsdDataAddr(&pin, cdbBuf), len(cdbBuf), bsdDataAddr(&pin, data), len(data), bsdDataAddr(&pin, rq), len(rq), timeout)
	err := solIoctl(d.fd, solUSCSICMD, b)
	if err != nil && !errors.Is(err, unix.EIO) {
		return scsiResult{}, bsdErrno(err)
	}
	return solDecodeUscsi(b, rq, err != nil)
}

// ilNVMe sends Identify and Get Log Page with the nvme(4D) ioctls on the
// controller's devctl node.
type ilNVMe struct{ fd int }

func (d ilNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	err := d.exec(cmd, data, true)
	if errors.Is(err, errILNVMeRAEUnsupported) {
		// Without RAE (NVMe 1.3), reading the health log can clear a
		// pending SMART asynchronous event, as on any older controller.
		err = d.exec(cmd, data, false)
	}
	return err
}

func (d ilNVMe) exec(cmd nvmeAdminCommand, data []byte, rae bool) error {
	var pin runtime.Pinner
	defer pin.Unpin()
	req, b, err := ilEncodeNVMe(cmd, bsdDataAddr(&pin, data), rae)
	if err != nil {
		return err
	}
	ioErr := solIoctl(d.fd, req, b)
	if derr := ilDecodeNVMeErr(b); derr != nil {
		return derr
	}
	return bsdErrno(ioErr)
}

type solSMARTDev struct {
	raw string
}

func (d solSMARTDev) read(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
	raw := d.raw
	if runtime.GOOS == "illumos" {
		if link, err := os.Readlink(raw); err == nil {
			if ctrl, ok := ilNVMeController(link); ok {
				fd, err := bsdOpen(ctrl, unix.O_RDONLY)
				if err != nil {
					return SMARTRawStat{}, err
				}
				defer unix.Close(fd)
				return readNVMe(ctx, ilNVMe{fd: fd}, opts)
			}
		}
	}
	fd, err := bsdOpen(raw, unix.O_RDONLY|unix.O_NDELAY)
	if err != nil {
		return SMARTRawStat{}, err
	}
	defer unix.Close(fd)
	return readSCSIDevice(ctx, solSCSI{fd: fd, timeout: opts.timeout}, opts)
}

// SMARTRawWithContext is SMARTRaw with a context.
//
// On illumos and Solaris, the disks are taken from /dev/rdsk. SCSI and SAS
// disks, and SATA disks through the SAT layer of sata(4D), are read with
// USCSICMD. On illumos, NVMe disks are read with the nvme(4D) Identify and
// Get Log Page ioctls on the controller; Solaris has no NVMe support here.
// All of these need root or the sys_devices privilege.
func SMARTRawWithContext(ctx context.Context, names ...string) (map[string]SMARTRawStat, error) {
	dev := common.HostDevWithContext(ctx)
	entries, err := os.ReadDir(filepath.Join(dev, "rdsk"))
	if err != nil {
		return map[string]SMARTRawStat{}, err
	}
	list := make([]string, 0, len(entries))
	for _, e := range entries {
		list = append(list, e.Name())
	}
	rdsk := filepath.Join(dev, "rdsk")
	disks := solDiskList(list)
	targets := make([]smartTarget, 0, len(disks))
	for _, name := range disks {
		raw, ok := solRawPath(rdsk, name)
		if !ok {
			continue
		}
		sd := solSMARTDev{raw: raw}
		targets = append(targets, smartTarget{name: name, device: filepath.Join(rdsk, name), read: sd.read})
	}
	return smartCollect(ctx, names, targets)
}
