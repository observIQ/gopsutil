// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly && amd64

package disk

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func TestSMARTDragonFlyHost(t *testing.T) {
	kd, err := unix.Sysctl("kern.disks")
	if err != nil {
		t.Fatal(err)
	}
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
	for _, d := range disks {
		if d.kind == fbsdDiskNVMe {
			s, ok := m[d.name]
			if assert.True(t, ok, d.name) {
				assert.Equal(t, SMARTProtocolNVMe, s.Protocol, d.name)
				assert.True(t, s.Has(SMARTFieldPowerOnHours), d.name)
			}
		}
	}
}
