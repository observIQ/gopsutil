// SPDX-License-Identifier: BSD-3-Clause
//go:build linux

package disk

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/common"
)

// Layouts from include/scsi/sg.h and include/uapi/linux/nvme_ioctl.h.
func TestSGIOHdrLayout(t *testing.T) {
	var h sgIOHdr
	if unsafe.Sizeof(uintptr(0)) == 8 {
		assert.Equal(t, uintptr(88), unsafe.Sizeof(h))
		assert.Equal(t, uintptr(16), unsafe.Offsetof(h.Dxferp))
		assert.Equal(t, uintptr(24), unsafe.Offsetof(h.Cmdp))
		assert.Equal(t, uintptr(32), unsafe.Offsetof(h.Sbp))
		assert.Equal(t, uintptr(40), unsafe.Offsetof(h.Timeout))
		assert.Equal(t, uintptr(56), unsafe.Offsetof(h.UsrPtr))
		assert.Equal(t, uintptr(64), unsafe.Offsetof(h.Status))
		assert.Equal(t, uintptr(67), unsafe.Offsetof(h.SbLenWr))
		assert.Equal(t, uintptr(68), unsafe.Offsetof(h.HostStatus))
		assert.Equal(t, uintptr(70), unsafe.Offsetof(h.DriverStatus))
		assert.Equal(t, uintptr(72), unsafe.Offsetof(h.Resid))
		assert.Equal(t, uintptr(80), unsafe.Offsetof(h.Info))
	} else {
		assert.Equal(t, uintptr(64), unsafe.Sizeof(h))
		assert.Equal(t, uintptr(16), unsafe.Offsetof(h.Dxferp))
		assert.Equal(t, uintptr(20), unsafe.Offsetof(h.Cmdp))
		assert.Equal(t, uintptr(24), unsafe.Offsetof(h.Sbp))
		assert.Equal(t, uintptr(28), unsafe.Offsetof(h.Timeout))
		assert.Equal(t, uintptr(44), unsafe.Offsetof(h.Status))
		assert.Equal(t, uintptr(48), unsafe.Offsetof(h.HostStatus))
		assert.Equal(t, uintptr(52), unsafe.Offsetof(h.Resid))
		assert.Equal(t, uintptr(60), unsafe.Offsetof(h.Info))
	}
	assert.Equal(t, uintptr(12), unsafe.Offsetof(h.DxferLen))
}

func TestNVMePassthruCmdLayout(t *testing.T) {
	var c nvmePassthruCmd
	assert.Equal(t, uintptr(72), unsafe.Sizeof(c))
	assert.Equal(t, uintptr(4), unsafe.Offsetof(c.NSID))
	assert.Equal(t, uintptr(16), unsafe.Offsetof(c.Metadata))
	assert.Equal(t, uintptr(24), unsafe.Offsetof(c.Addr))
	assert.Equal(t, uintptr(36), unsafe.Offsetof(c.DataLen))
	assert.Equal(t, uintptr(40), unsafe.Offsetof(c.CDW10))
	assert.Equal(t, uintptr(64), unsafe.Offsetof(c.TimeoutMs))
	assert.Equal(t, uintptr(68), unsafe.Offsetof(c.Result))
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
}

func fakeSysfs(t *testing.T) (context.Context, string, string) {
	t.Helper()
	root := t.TempDir()
	sys, dev := filepath.Join(root, "sys"), filepath.Join(root, "dev")
	for _, n := range []string{"loop0", "sr0", "dm-0", "md0", "zram0", "ram0", "nbd0", "fd0"} {
		require.NoError(t, os.MkdirAll(filepath.Join(sys, "block", n), 0o755))
	}
	// NVMe namespaces point at their controller.
	for _, c := range []string{"nvme0", "nvme1"} {
		require.NoError(t, os.MkdirAll(filepath.Join(sys, "devices", "pci", "nvme", c), 0o755))
	}
	writeFile(t, filepath.Join(sys, "devices", "pci", "nvme", "nvme0", "hwmon2", "temp1_input"), "30850\n")
	require.NoError(t, os.MkdirAll(filepath.Join(sys, "block", "nvme0n1"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join(sys, "devices", "pci", "nvme", "nvme0"), filepath.Join(sys, "block", "nvme0n1", "device")))
	require.NoError(t, os.MkdirAll(filepath.Join(sys, "block", "nvme1n1"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join(sys, "devices", "pci", "nvme", "nvme1"), filepath.Join(sys, "block", "nvme1n1", "device")))
	// SATA disk with drivetemp, virtio disk without a sensor.
	writeFile(t, filepath.Join(sys, "block", "sda", "device", "hwmon", "hwmon3", "temp1_input"), "36000\n")
	require.NoError(t, os.MkdirAll(filepath.Join(sys, "block", "vda", "device"), 0o755))
	writeFile(t, filepath.Join(dev, "nvme0"), "")
	ctx := context.WithValue(context.Background(), common.EnvKey, common.EnvMap{
		common.HostSysEnvKey: sys,
		common.HostDevEnvKey: dev,
	})
	return ctx, sys, dev
}

func TestLinuxSMARTDevices(t *testing.T) {
	ctx, sys, dev := fakeSysfs(t)
	got, err := linuxSMARTDevices(ctx)
	require.NoError(t, err)
	assert.Equal(t, []linuxSMARTDev{
		{name: "nvme0n1", device: filepath.Join(dev, "nvme0"), nvme: true, hwmon: filepath.Join(sys, "block", "nvme0n1", "device", "hwmon2", "temp1_input")},
		{name: "nvme1n1", device: filepath.Join(dev, "nvme1n1"), nvme: true},
		{name: "sda", device: filepath.Join(dev, "sda"), hwmon: filepath.Join(sys, "block", "sda", "device", "hwmon", "hwmon3", "temp1_input")},
		{name: "vda", device: filepath.Join(dev, "vda")},
	}, got)
}

func TestReadHwmonTemp(t *testing.T) {
	d := t.TempDir()
	for in, want := range map[string]int64{"30850\n": 31, "30499": 30, "-5500\n": -6, "0": 0} {
		p := filepath.Join(d, "t")
		writeFile(t, p, in)
		got, err := readHwmonTemp(p)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	writeFile(t, filepath.Join(d, "bad"), "n/a")
	_, err := readHwmonTemp(filepath.Join(d, "bad"))
	require.Error(t, err)
	_, err = readHwmonTemp(filepath.Join(d, "missing"))
	require.Error(t, err)
}

func TestLinuxErrno(t *testing.T) {
	require.ErrorIs(t, linuxErrno(unix.EPERM), os.ErrPermission)
	require.ErrorIs(t, linuxErrno(unix.EACCES), os.ErrPermission)
	require.ErrorIs(t, linuxErrno(unix.ENOTTY), ErrSMARTNotSupported)
	require.ErrorIs(t, linuxErrno(unix.EINVAL), ErrSMARTNotSupported)
	require.ErrorIs(t, linuxErrno(unix.EOPNOTSUPP), ErrSMARTNotSupported)
	err := linuxErrno(unix.EIO)
	require.ErrorIs(t, err, unix.EIO)
	require.NotErrorIs(t, err, ErrSMARTNotSupported)
	require.NoError(t, linuxErrno(nil))
}

func TestWithSensorFallback(t *testing.T) {
	d := t.TempDir()
	hw := filepath.Join(d, "hwmon2", "temp1_input")
	writeFile(t, hw, "41000\n")
	failWith := func(err error) func(context.Context, smartOptions) (SMARTRawStat, error) {
		return func(context.Context, smartOptions) (SMARTRawStat, error) { return SMARTRawStat{}, err }
	}

	for _, cause := range []error{os.ErrPermission, ErrSMARTNotSupported, ErrSMARTDisabled} {
		r, err := withSensorFallback(failWith(cause), hw)(context.Background(), smartOptions{})
		require.NoError(t, err, "cause %v", cause)
		assert.Equal(t, SMARTProtocolSensor, r.Protocol)
		assert.Equal(t, SMARTSensorReading{Source: "hwmon2", TemperatureCelsius: 41}, r.Sensor)
	}
	_, err := withSensorFallback(failWith(ErrDeviceStandby), hw)(context.Background(), smartOptions{})
	require.ErrorIs(t, err, ErrDeviceStandby, "a sleeping drive is left alone")
	_, err = withSensorFallback(failWith(context.Canceled), hw)(context.Background(), smartOptions{})
	require.ErrorIs(t, err, context.Canceled)
	_, err = withSensorFallback(failWith(os.ErrPermission), "")(context.Background(), smartOptions{})
	require.ErrorIs(t, err, os.ErrPermission, "no sensor, original error")
	_, err = withSensorFallback(failWith(os.ErrPermission), filepath.Join(d, "missing"))(context.Background(), smartOptions{})
	require.ErrorIs(t, err, os.ErrPermission, "unreadable sensor, original error")

	ok := func(context.Context, smartOptions) (SMARTRawStat, error) {
		return SMARTRawStat{Protocol: SMARTProtocolNVMe}, nil
	}
	r, err := withSensorFallback(ok, hw)(context.Background(), smartOptions{})
	require.NoError(t, err)
	assert.Equal(t, SMARTProtocolNVMe, r.Protocol)
}

// TestSMARTLinuxHost reads the real disks of the host. As root it expects
// full data from NVMe; unprivileged it expects the hwmon temperature.
func TestSMARTLinuxHost(t *testing.T) {
	m, err := SMARTWithContext(context.Background())
	var w *Warnings
	if err != nil && !errors.As(err, &w) {
		t.Fatalf("unexpected error type %T: %v", err, err)
	}
	for k, s := range m {
		t.Logf("%s: %s", k, s)
		assert.NotEqual(t, SMARTHealth(""), s.Health)
		if s.Has(SMARTFieldTemperatureCelsius) {
			assert.True(t, s.TemperatureCelsius > -40 && s.TemperatureCelsius < 150, k)
		}
	}
	if w != nil {
		for _, e := range w.List {
			t.Logf("warning: %v", e)
		}
	}
	matches, _ := filepath.Glob("/sys/block/nvme*n*/device/hwmon*/temp1_input")
	if len(matches) == 0 {
		t.Skip("no NVMe disk with an hwmon sensor")
	}
	name := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(matches[0]))))
	s, ok := m[name]
	require.True(t, ok, "%s missing", name)
	if os.Geteuid() == 0 {
		assert.Equal(t, SMARTProtocolNVMe, s.Protocol)
		assert.NotEmpty(t, s.Model)
		assert.True(t, s.Has(SMARTFieldPowerOnHours))
	} else {
		assert.Contains(t, []SMARTProtocol{SMARTProtocolSensor, SMARTProtocolNVMe}, s.Protocol)
		assert.True(t, s.Has(SMARTFieldTemperatureCelsius))
	}
}
