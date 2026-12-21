// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris && amd64

package disk

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSMARTSolarisHost(t *testing.T) {
	entries, err := os.ReadDir("/dev/rdsk")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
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
	var disks []string
	for _, d := range solDiskList(names) {
		if _, ok := solRawPath("/dev/rdsk", d); ok {
			disks = append(disks, d)
		}
	}
	assert.Equal(t, len(disks), len(m)+nWarn, "every disk is a result or a warning")
	if os.Geteuid() != 0 {
		assert.Empty(t, m, "reading needs root")
		return
	}
	for _, d := range disks {
		link, err := os.Readlink("/dev/rdsk/" + d + "p0")
		if err != nil {
			continue
		}
		if _, nvme := ilNVMeController(link); nvme && runtime.GOOS == "illumos" {
			s, ok := m[d]
			if assert.True(t, ok, d) {
				assert.Equal(t, SMARTProtocolNVMe, s.Protocol, d)
				assert.True(t, s.Has(SMARTFieldPowerOnHours), d)
			}
		}
	}
}
