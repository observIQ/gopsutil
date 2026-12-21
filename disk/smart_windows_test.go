// SPDX-License-Identifier: BSD-3-Clause
//go:build windows

package disk

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWinErr(t *testing.T) {
	require.ErrorIs(t, winErr(windows.ERROR_ACCESS_DENIED), os.ErrPermission)
	require.ErrorIs(t, winErr(windows.ERROR_INVALID_FUNCTION), ErrSMARTNotSupported)
	require.ErrorIs(t, winErr(windows.ERROR_NOT_SUPPORTED), ErrSMARTNotSupported)
	require.ErrorIs(t, winErr(windows.ERROR_INVALID_PARAMETER), ErrSMARTNotSupported)
	err := winErr(windows.ERROR_IO_DEVICE)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSMARTNotSupported)
	require.NoError(t, winErr(nil))
}

func winIsAdmin() bool {
	var sid *windows.SID
	if err := windows.AllocateAndInitializeSid(&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID, windows.DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sid); err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	ok, err := windows.Token(0).IsMember(sid)
	return err == nil && ok
}

// TestSMARTWindowsHost reads the real disks of the host. As Administrator
// at least one disk should be read with a real protocol.
func TestSMARTWindowsHost(t *testing.T) {
	m, err := SMARTWithContext(context.Background())
	var w *Warnings
	if err != nil && !errors.As(err, &w) {
		t.Fatalf("unexpected error type %T: %v", err, err)
	}
	if w != nil {
		for _, e := range w.List {
			t.Logf("warning: %v", e)
		}
	}
	if len(winPhysicalDrives()) == 0 {
		t.Skip("no physical drives")
	}
	for k, s := range m {
		t.Logf("%s: %s", k, s)
		assert.NotEqual(t, SMARTHealth(""), s.Health)
		if s.Has(SMARTFieldTemperatureCelsius) {
			assert.True(t, s.TemperatureCelsius > -40 && s.TemperatureCelsius < 150, k)
		}
	}
	if winIsAdmin() {
		explained := 0
		if w != nil {
			explained = len(w.List)
		}
		assert.Equal(t, len(winPhysicalDrives()), len(m)+explained, "every drive is either read or explained")
	}
}

// TestWinSensorHost reads the unprivileged temperature path directly, so
// its result is visible even when the pass-through read succeeds.
func TestWinSensorHost(t *testing.T) {
	for _, d := range winPhysicalDrives() {
		desc, err := d.descriptor()
		require.NoError(t, err, d.name)
		r, err := d.sensor(context.Background(), smartOptions{})
		if err != nil {
			t.Logf("%s (bus type %d): sensor: %v", d.name, desc.busType, err)
			continue
		}
		t.Logf("%s (bus type %d): sensor %d C", d.name, desc.busType, r.Sensor.TemperatureCelsius)
		assert.Equal(t, SMARTProtocolSensor, r.Protocol)
		assert.True(t, r.Sensor.TemperatureCelsius > -40 && r.Sensor.TemperatureCelsius < 150)
	}
}
