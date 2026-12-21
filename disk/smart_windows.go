// SPDX-License-Identifier: BSD-3-Clause
//go:build windows

package disk

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winMaxPhysicalDrives = 64
	winDescriptorSize    = 1024
)

var winPtrSize = int(unsafe.Sizeof(uintptr(0)))

// winErr maps a DeviceIoControl or CreateFile error. ERROR_ACCESS_DENIED
// already matches os.ErrPermission; "this driver has no such request"
// becomes ErrSMARTNotSupported.
func winErr(err error) error {
	if err == nil {
		return nil
	}
	var errno windows.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.ERROR_INVALID_FUNCTION, windows.ERROR_NOT_SUPPORTED, windows.ERROR_INVALID_PARAMETER,
			windows.ERROR_GEN_FAILURE:
			return fmt.Errorf("%w (%w)", ErrSMARTNotSupported, errno)
		}
	}
	return err
}

// winIoctlFunc is DeviceIoControl on byte buffers. Each transport holds
// one so that tests can stand in for the storage driver; nil means the
// real call.
type winIoctlFunc func(h windows.Handle, code uint32, in, out []byte) (uint32, error)

// do runs the IOCTL and maps its error with winErr.
func (f winIoctlFunc) do(h windows.Handle, code uint32, in, out []byte) (uint32, error) {
	if f == nil {
		f = winDeviceIoControl
	}
	n, err := f(h, code, in, out)
	return n, winErr(err)
}

func winDeviceIoControl(h windows.Handle, code uint32, in, out []byte) (uint32, error) {
	var inp, outp *byte
	if len(in) > 0 {
		inp = &in[0]
	}
	if len(out) > 0 {
		outp = &out[0]
	}
	var n uint32
	err := windows.DeviceIoControl(h, code, inp, uint32(len(in)), outp, uint32(len(out)), &n, nil)
	return n, err
}

func winTimeoutSec(d time.Duration) uint32 {
	s := uint32(d / time.Second)
	if s == 0 {
		s = 1
	}
	return s
}

// winATA sends ATA commands with IOCTL_ATA_PASS_THROUGH.
type winATA struct {
	h       windows.Handle
	timeout time.Duration
	ioctl   winIoctlFunc
}

func (d winATA) execATA(_ context.Context, cmd ataCommand, data []byte) (ataRegisters, error) {
	if err := cmd.checkAllowed(); err != nil {
		return ataRegisters{}, err
	}
	b := winEncodeATAPassThroughEx(cmd, len(data), winTimeoutSec(d.timeout), winPtrSize)
	if _, err := d.ioctl.do(d.h, winIOCTLATAPassThrough, b, b); err != nil {
		return ataRegisters{}, err
	}
	regs, err := winDecodeATAPassThroughEx(b, winPtrSize)
	if err != nil {
		return ataRegisters{}, err
	}
	if regs.Status&ataStatusErr != 0 {
		if regs.Error&ataErrorAbrt != 0 {
			return regs, fmt.Errorf("ATA command %02Xh aborted: %w", cmd.Command, ErrSMARTNotSupported)
		}
		return regs, fmt.Errorf("ATA command %02Xh failed, error register %02Xh", cmd.Command, regs.Error)
	}
	copy(data, b[winATAHeaderSize(winPtrSize):])
	return regs, nil
}

// winSCSI sends SCSI commands with IOCTL_SCSI_PASS_THROUGH (buffered, so
// no user pointers cross into the driver).
type winSCSI struct {
	h       windows.Handle
	timeout time.Duration
	ioctl   winIoctlFunc
}

func (d winSCSI) execSCSI(_ context.Context, cdb, data []byte) (scsiResult, error) {
	if err := checkSCSICDBAllowed(cdb); err != nil {
		return scsiResult{}, err
	}
	b := winEncodeSCSIPassThrough(cdb, len(data), winTimeoutSec(d.timeout), winPtrSize)
	if _, err := d.ioctl.do(d.h, winIOCTLSCSIPassThrough, b, b); err != nil {
		return scsiResult{}, err
	}
	res, payload, err := winDecodeSCSIPassThrough(b, winPtrSize)
	if err != nil {
		return scsiResult{}, err
	}
	copy(data, payload)
	return res, nil
}

// winNVMe reads NVMe data through the in-box driver's protocol-specific
// storage query, which is the supported way to reach Identify and Get Log
// Page on StorNVMe. The driver builds the admin command itself.
type winNVMe struct {
	h     windows.Handle
	ioctl winIoctlFunc
}

func (d winNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	dataType, value, err := winNVMeRequest(cmd)
	if err != nil {
		return err
	}
	var lastErr error
	for _, prop := range []uint32{winStorageAdapterProtocolSpecificProperty, winStorageDeviceProtocolSpecificProperty} {
		b := winEncodeProtocolQuery(prop, winProtocolTypeNVMe, dataType, value, len(data))
		if _, err := d.ioctl.do(d.h, winIOCTLStorageQueryProperty, b, b); err != nil {
			lastErr = err
			continue
		}
		payload, err := winDecodeProtocolReply(b, len(data))
		if err != nil {
			lastErr = err
			continue
		}
		copy(data, payload)
		return nil
	}
	return lastErr
}

// winQueryProperty runs a standard IOCTL_STORAGE_QUERY_PROPERTY and
// returns the bytes the driver wrote.
func winQueryProperty(h windows.Handle, ioctl winIoctlFunc, propertyID uint32, size int) ([]byte, error) {
	in := make([]byte, 12) // STORAGE_PROPERTY_QUERY: PropertyId, QueryType, AdditionalParameters
	binary.LittleEndian.PutUint32(in, propertyID)
	out := make([]byte, size)
	n, err := ioctl.do(h, winIOCTLStorageQueryProperty, in, out)
	if err != nil {
		return nil, err
	}
	return out[:n], nil
}

func winOpen(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("open %s: %w", path, err)
	}
	return h, nil
}

type winDrive struct {
	name string
	path string
}

func winPhysicalDrives() []winDrive {
	var drives []winDrive
	for i := 0; i < winMaxPhysicalDrives; i++ {
		path := `\\.\PhysicalDrive` + strconv.Itoa(i)
		h, err := winOpen(path, 0)
		if err != nil {
			continue
		}
		windows.CloseHandle(h)
		drives = append(drives, winDrive{name: "PhysicalDrive" + strconv.Itoa(i), path: path})
	}
	return drives
}

func (d winDrive) descriptor() (winDeviceDescriptor, error) {
	h, err := winOpen(d.path, 0)
	if err != nil {
		return winDeviceDescriptor{}, err
	}
	defer windows.CloseHandle(h)
	return winQueryDescriptor(h, nil)
}

func winQueryDescriptor(h windows.Handle, ioctl winIoctlFunc) (winDeviceDescriptor, error) {
	b, err := winQueryProperty(h, ioctl, winStorageDeviceProperty, winDescriptorSize)
	if err != nil {
		return winDeviceDescriptor{}, err
	}
	return winParseDeviceDescriptor(b)
}

// read reads the drive with pass-through, which needs Administrator.
// The handle needs GENERIC_WRITE for the pass-through IOCTLs; only the
// read-only commands on the allowlist are ever sent through it.
func (d winDrive) read(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
	desc, err := d.descriptor()
	if err != nil {
		return SMARTRawStat{}, err
	}
	if err := winBusSupported(desc.busType); err != nil {
		return SMARTRawStat{}, err
	}
	h, err := winOpen(d.path, windows.GENERIC_READ|windows.GENERIC_WRITE)
	if err != nil {
		return SMARTRawStat{}, err
	}
	defer windows.CloseHandle(h)
	return winReadBus(ctx, desc.busType, h, nil, opts)
}

// winReadBus picks the transport from the bus type: the NVMe storage
// query for NVMe, ATA pass-through for ATA and SATA (then SCSI when the
// driver has no ATA pass-through), SCSI pass-through for the rest.
func winReadBus(ctx context.Context, busType uint32, h windows.Handle, ioctl winIoctlFunc, opts smartOptions) (SMARTRawStat, error) {
	switch busType {
	case winBusTypeNVMe:
		return readNVMe(ctx, winNVMe{h: h, ioctl: ioctl}, opts)
	case winBusTypeATA, winBusTypeSATA:
		r, err := readATA(ctx, winATA{h: h, timeout: opts.timeout, ioctl: ioctl}, opts)
		if err == nil || !errors.Is(err, ErrSMARTNotSupported) {
			return r, err
		}
	}
	return readSCSIDevice(ctx, winSCSI{h: h, timeout: opts.timeout, ioctl: ioctl}, opts)
}

// sensor reads StorageDeviceTemperatureProperty, which needs no
// privilege.
func (d winDrive) sensor(_ context.Context, _ smartOptions) (SMARTRawStat, error) {
	h, err := winOpen(d.path, 0)
	if err != nil {
		return SMARTRawStat{}, err
	}
	defer windows.CloseHandle(h)
	return winReadSensor(h, nil)
}

// winReadSensor reads the device temperature and, for the model and
// serial, the device descriptor, both on the one unprivileged handle.
func winReadSensor(h windows.Handle, ioctl winIoctlFunc) (SMARTRawStat, error) {
	b, err := winQueryProperty(h, ioctl, winStorageDeviceTemperatureProperty, winDescriptorSize)
	if err != nil {
		return SMARTRawStat{}, err
	}
	t, ok := winParseTemperature(b)
	if !ok {
		return SMARTRawStat{}, fmt.Errorf("no device temperature: %w", ErrSMARTNotSupported)
	}
	r := SMARTRawStat{
		Protocol: SMARTProtocolSensor,
		Sensor:   SMARTSensorReading{Source: "StorageDeviceTemperatureProperty", TemperatureCelsius: t},
	}
	if desc, err := winQueryDescriptor(h, ioctl); err == nil {
		r.Model = strings.TrimSpace(desc.vendor + " " + desc.product)
		r.SerialNumber = desc.serial
		r.FirmwareRevision = desc.revision
	}
	return r, nil
}

// SMARTRawWithContext is SMARTRaw with a context.
//
// On Windows, disks are named PhysicalDriveN. NVMe is read through the
// in-box driver's protocol-specific storage query, ATA through
// IOCTL_ATA_PASS_THROUGH and SCSI through IOCTL_SCSI_PASS_THROUGH, all of
// which need Administrator. Without it, a disk whose driver reports
// StorageDeviceTemperatureProperty is returned with SMARTProtocolSensor.
func SMARTRawWithContext(ctx context.Context, names ...string) (map[string]SMARTRawStat, error) {
	drives := winPhysicalDrives()
	targets := make([]smartTarget, 0, len(drives))
	for _, d := range drives {
		targets = append(targets, smartTarget{name: d.name, device: d.path, read: withFallback(d.read, d.sensor)})
	}
	return smartCollect(ctx, names, targets)
}
