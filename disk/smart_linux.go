// SPDX-License-Identifier: BSD-3-Clause
//go:build linux

package disk

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// sgIOHdr is struct sg_io_hdr from include/scsi/sg.h.
type sgIOHdr struct {
	InterfaceID    int32
	DxferDirection int32
	CmdLen         uint8
	MxSbLen        uint8
	IovecCount     uint16
	DxferLen       uint32
	Dxferp         unsafe.Pointer
	Cmdp           unsafe.Pointer
	Sbp            unsafe.Pointer
	Timeout        uint32
	Flags          uint32
	PackID         int32
	UsrPtr         unsafe.Pointer
	Status         uint8
	MaskedStatus   uint8
	MsgStatus      uint8
	SbLenWr        uint8
	HostStatus     uint16
	DriverStatus   uint16
	Resid          int32
	Duration       uint32
	Info           uint32
}

// nvmePassthruCmd is struct nvme_passthru_cmd (nvme_admin_cmd) from
// include/uapi/linux/nvme_ioctl.h.
type nvmePassthruCmd struct {
	Opcode      uint8
	Flags       uint8
	Rsvd1       uint16
	NSID        uint32
	CDW2        uint32
	CDW3        uint32
	Metadata    uint64
	Addr        uint64
	MetadataLen uint32
	DataLen     uint32
	CDW10       uint32
	CDW11       uint32
	CDW12       uint32
	CDW13       uint32
	CDW14       uint32
	CDW15       uint32
	TimeoutMs   uint32
	Result      uint32
}

const (
	linuxSGIO            = 0x2285
	linuxSGDxferNone     = -1
	linuxSGDxferFromDev  = -3
	linuxSGInterfaceID   = 'S'
	linuxSenseLen        = 64
	linuxDriverSenseMask = 0x0F
	linuxDriverSense     = 0x08
	// _IOWR('N', 0x41, struct nvme_admin_cmd). The size and direction
	// bits come out the same on every Linux architecture.
	linuxNVMeIoctlAdminCmd = 0xC0484E41
)

type linuxSMARTDev struct {
	name   string
	device string
	nvme   bool
	hwmon  string
}

var (
	linuxSkipBlockPrefixes = []string{"loop", "ram", "zram", "dm-", "md", "sr", "nbd", "fd", "zd", "rbd", "drbd"}
	linuxNVMeNamespace     = regexp.MustCompile(`^nvme\d+n\d+$`)
	linuxNVMeController    = regexp.MustCompile(`^nvme\d+$`)
)

// linuxSMARTDevices lists the whole disks in /sys/block that can carry
// health data, with the node to open and an optional hwmon temperature.
func linuxSMARTDevices(ctx context.Context) ([]linuxSMARTDev, error) {
	blockDir := common.HostSysWithContext(ctx, "block")
	entries, err := os.ReadDir(blockDir)
	if err != nil {
		return nil, err
	}
	var devs []linuxSMARTDev
	for _, e := range entries {
		name := e.Name()
		if skipLinuxBlock(name) {
			continue
		}
		d := linuxSMARTDev{name: name, device: common.HostDevWithContext(ctx, name)}
		devDir := filepath.Join(blockDir, name, "device")
		if strings.HasPrefix(name, "nvme") {
			if !linuxNVMeNamespace.MatchString(name) {
				continue // hidden multipath paths such as nvme0c0n1
			}
			d.nvme = true
			if target, err := filepath.EvalSymlinks(devDir); err == nil {
				ctrl := filepath.Base(target)
				if p := common.HostDevWithContext(ctx, ctrl); linuxNVMeController.MatchString(ctrl) && pathExists(p) {
					d.device = p
				}
			}
		}
		for _, pattern := range []string{"hwmon*/temp1_input", "hwmon/hwmon*/temp1_input"} {
			if m, _ := filepath.Glob(filepath.Join(devDir, pattern)); len(m) > 0 {
				sort.Strings(m)
				d.hwmon = m[0]
				break
			}
		}
		devs = append(devs, d)
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].name < devs[j].name })
	return devs, nil
}

func skipLinuxBlock(name string) bool {
	for _, p := range linuxSkipBlockPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// readHwmonTemp reads an hwmon temperature in millidegrees and rounds it
// to whole degrees Celsius.
func readHwmonTemp(path string) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, err
	}
	return int64(math.Round(float64(v) / 1000)), nil
}

// linuxErrno maps an ioctl or open error. Permission errors keep
// matching os.ErrPermission; "this node has no such ioctl" becomes
// ErrSMARTNotSupported.
func linuxErrno(err error) error {
	if err == nil {
		return nil
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		switch errno {
		case unix.ENOTTY, unix.EINVAL, unix.EOPNOTSUPP, unix.ENOSYS, unix.ENXIO:
			return fmt.Errorf("%w (%w)", ErrSMARTNotSupported, errno)
		}
	}
	return err
}

type smartReadFunc = func(context.Context, smartOptions) (SMARTRawStat, error)

// withSensorFallback falls back to the unprivileged hwmon temperature
// when the device cannot be read (no permission, no health interface).
// A drive skipped for standby stays skipped, since the drivetemp sensor
// can wake it.
func withSensorFallback(read smartReadFunc, hwmon string) smartReadFunc {
	return func(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
		r, err := read(ctx, opts)
		if err == nil || hwmon == "" || errors.Is(err, ErrDeviceStandby) || ctx.Err() != nil ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return r, err
		}
		t, terr := readHwmonTemp(hwmon)
		if terr != nil {
			return r, err
		}
		return SMARTRawStat{
			Protocol: SMARTProtocolSensor,
			Model:    r.Model,
			Sensor:   SMARTSensorReading{Source: filepath.Base(filepath.Dir(hwmon)), TemperatureCelsius: t},
		}, nil
	}
}

func openLinuxDevice(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return fd, nil
}

type linuxSCSI struct {
	fd      int
	timeout time.Duration
}

func (d linuxSCSI) execSCSI(_ context.Context, cdb, data []byte) (scsiResult, error) {
	if err := checkSCSICDBAllowed(cdb); err != nil {
		return scsiResult{}, err
	}
	sense := make([]byte, linuxSenseLen)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&cdb[0])
	pin.Pin(&sense[0])
	h := sgIOHdr{
		InterfaceID:    linuxSGInterfaceID,
		DxferDirection: linuxSGDxferNone,
		CmdLen:         uint8(len(cdb)),
		MxSbLen:        linuxSenseLen,
		Cmdp:           unsafe.Pointer(&cdb[0]),
		Sbp:            unsafe.Pointer(&sense[0]),
		Timeout:        uint32(d.timeout.Milliseconds()),
	}
	if len(data) > 0 {
		pin.Pin(&data[0])
		h.DxferDirection = linuxSGDxferFromDev
		h.DxferLen = uint32(len(data))
		h.Dxferp = unsafe.Pointer(&data[0])
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(d.fd), linuxSGIO, uintptr(unsafe.Pointer(&h))); errno != 0 {
		return scsiResult{}, linuxErrno(errno)
	}
	if h.HostStatus != 0 {
		return scsiResult{}, fmt.Errorf("SG_IO host status %04Xh", h.HostStatus)
	}
	if ds := h.DriverStatus & linuxDriverSenseMask; ds != 0 && ds != linuxDriverSense {
		return scsiResult{}, fmt.Errorf("SG_IO driver status %04Xh", h.DriverStatus)
	}
	return scsiResult{status: h.Status, sense: sense[:h.SbLenWr]}, nil
}

type linuxNVMe struct {
	fd      int
	timeout time.Duration
}

func (d linuxNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	if err := cmd.checkAllowed(); err != nil {
		return err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&data[0])
	c := nvmePassthruCmd{
		Opcode:    cmd.Opcode,
		NSID:      cmd.NSID,
		Addr:      uint64(uintptr(unsafe.Pointer(&data[0]))),
		DataLen:   uint32(len(data)),
		CDW10:     cmd.CDW10,
		CDW11:     cmd.CDW11,
		CDW12:     cmd.CDW12,
		CDW13:     cmd.CDW13,
		CDW14:     cmd.CDW14,
		CDW15:     cmd.CDW15,
		TimeoutMs: uint32(d.timeout.Milliseconds()),
	}
	r, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(d.fd), linuxNVMeIoctlAdminCmd, uintptr(unsafe.Pointer(&c)))
	if errno != 0 {
		return linuxErrno(errno)
	}
	return nvmeStatusErr(uint32(r))
}

func (d linuxSMARTDev) read(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
	fd, err := openLinuxDevice(d.device)
	if err != nil {
		return SMARTRawStat{}, err
	}
	defer unix.Close(fd)
	if d.nvme {
		return readNVMe(ctx, linuxNVMe{fd: fd, timeout: opts.timeout}, opts)
	}
	return readSCSIDevice(ctx, linuxSCSI{fd: fd, timeout: opts.timeout}, opts)
}

// SMARTRawWithContext is SMARTRaw with a context.
//
// On Linux, ATA and SAS disks are read with SG_IO, ATA through ATA
// PASS-THROUGH(16), which needs CAP_SYS_RAWIO. NVMe controllers are read
// with NVME_IOCTL_ADMIN_CMD, which needs CAP_SYS_ADMIN for Get Log Page.
// Without those, a disk that has an hwmon temperature sensor (the nvme
// and drivetemp drivers) is reported with SMARTProtocolSensor.
func SMARTRawWithContext(ctx context.Context, names ...string) (map[string]SMARTRawStat, error) {
	devs, err := linuxSMARTDevices(ctx)
	if err != nil {
		return map[string]SMARTRawStat{}, err
	}
	targets := make([]smartTarget, 0, len(devs))
	for _, d := range devs {
		targets = append(targets, smartTarget{name: d.name, device: d.device, read: withSensorFallback(d.read, d.hwmon)})
	}
	return smartCollect(ctx, names, targets)
}
