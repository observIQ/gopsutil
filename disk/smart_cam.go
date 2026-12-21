// SPDX-License-Identifier: BSD-3-Clause
//go:build (freebsd && (amd64 || 386 || arm64 || arm)) || (dragonfly && amd64)

package disk

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// CAM pass-through shared by FreeBSD and DragonFly. fbsdLayoutNative is
// set per OS and architecture.

// fbsdCAM sends CCBs to a pass(4) device.
type fbsdCAM struct {
	fd      int
	timeout time.Duration
}

func (d fbsdCAM) execSCSI(_ context.Context, cdb, data []byte) (scsiResult, error) {
	if err := checkSCSICDBAllowed(cdb); err != nil {
		return scsiResult{}, err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	l := fbsdLayoutNative
	ccb := l.encodeSCSIIO(cdb, bsdDataAddr(&pin, data), len(data), uint32(d.timeout.Milliseconds()))
	if err := bsdIoctl(d.fd, l.camIOCommand, ccb); err != nil {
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
	ccb := l.encodeATAIO(cmd, bsdDataAddr(&pin, data), len(data), uint32(d.timeout.Milliseconds()))
	if err := bsdIoctl(d.fd, l.camIOCommand, ccb); err != nil {
		return ataRegisters{}, err
	}
	st, regs := l.decodeATAIO(ccb)
	return regs, fbsdATAResultErr(st, regs, cmd.Command)
}

// fbsdNVMe sends admin commands to an NVMe controller node (/dev/nvmeN).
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
	fd, err := bsdOpen(d.dev+"/xpt0", unix.O_RDWR)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	if err := bsdIoctl(fd, l.camGetPassthru, ccb); err != nil {
		if errors.Is(err, unix.ENOENT) {
			// Not a CAM disk, such as vtbd(4) or mmcsd(4).
			return "", fmt.Errorf("no pass(4) device for %s: %w", d.name, ErrSMARTNotSupported)
		}
		return "", fmt.Errorf("CAMGETPASSTHRU: %w", err)
	}
	return l.decodeGetPassthru(ccb)
}

// fbsdController returns the NVMe controller node behind an nda(4) or
