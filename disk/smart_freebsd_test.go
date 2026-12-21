// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && (amd64 || 386 || arm64 || arm)

package disk

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestFreeBSDNativeLayout(t *testing.T) {
	assert.Positive(t, fbsdLayoutNative.ccbSize)
}

func TestSMARTFreeBSDHost(t *testing.T) {
	kd, err := unix.Sysctl("kern.disks")
	require.NoError(t, err)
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
	nWarn := 0
	if w != nil {
		nWarn = len(w.List)
		for _, e := range w.List {
			t.Logf("warning: %v", e)
		}
	}
	disks := fbsdDiskList(kd)
	assert.Equal(t, len(disks), len(m)+nWarn, "every disk is a result or a warning")
	if os.Geteuid() != 0 {
		assert.Empty(t, m, "reading needs root")
		return
	}
	// hw.machine_arch reads i386 in a 32-bit process; kern.supported_archs
	// lists amd64 only on a 64-bit kernel.
	if archs, _ := unix.Sysctl("kern.supported_archs"); runtime.GOARCH == "386" && strings.Contains(archs, "amd64") {
		// The amd64 kernel has no 32-bit compat for CAMIOCOMMAND,
		// CAMGETPASSTHRU or NVME_PASSTHROUGH_CMD, so a 386 binary gets
		// ENOTTY: every disk is a not-supported warning.
		assert.Empty(t, m)
		require.NotNil(t, w)
		for _, e := range w.List {
			require.ErrorIs(t, e, ErrSMARTNotSupported)
		}
		return
	}
	for _, d := range disks {
		s, ok := m[d.name]
		switch d.kind {
		case fbsdDiskATA:
			if assert.True(t, ok, d.name) {
				assert.Equal(t, SMARTProtocolATA, s.Protocol, d.name)
				assert.NotEmpty(t, s.Model, d.name)
			}
		case fbsdDiskNVMe:
			if assert.True(t, ok, d.name) {
				assert.Equal(t, SMARTProtocolNVMe, s.Protocol, d.name)
				assert.True(t, s.Has(SMARTFieldPowerOnHours), d.name)
			}
		}
	}
}
