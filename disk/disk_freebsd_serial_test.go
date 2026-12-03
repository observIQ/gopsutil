// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package disk

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SerialNumber must not need the geom command, and must agree with the
// ident line geom disk list prints for each disk.
func TestSerialNumberWithoutGeom(t *testing.T) {
	counters, err := IOCounters()
	require.NoError(t, err)

	want := map[string]string{}
	for name := range counters {
		out, err := exec.CommandContext(t.Context(), "geom", "disk", "list", name).Output()
		if err != nil {
			continue // not a DISK geom (cd, pass)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ident:"); ok {
				if v = strings.TrimSpace(v); v == "(null)" {
					v = ""
				}
				want[name] = v
				break
			}
		}
	}
	require.NotEmpty(t, want, "no disks in %v", counters)
	t.Logf("geom disk list: %q", want)

	t.Setenv("PATH", "")
	for name, ident := range want {
		got, err := SerialNumber(name)
		require.NoError(t, err, name)
		assert.Equal(t, ident, got, name)
	}
	_, err = SerialNumber("nosuchdisk0")
	assert.Error(t, err)
}
