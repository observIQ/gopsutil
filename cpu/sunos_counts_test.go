// SPDX-License-Identifier: BSD-3-Clause
package cpu

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// `kstat -p` cpu_info output of a 4-vCPU SmartOS host: one chip, two cores, two threads each.
const cpuInfo4CPU2Core = `cpu_info:0:cpu_info0:chip_id	0
cpu_info:0:cpu_info0:core_id	0
cpu_info:0:cpu_info0:state	on-line
cpu_info:1:cpu_info1:chip_id	0
cpu_info:1:cpu_info1:core_id	1
cpu_info:1:cpu_info1:state	on-line
cpu_info:2:cpu_info2:chip_id	0
cpu_info:2:cpu_info2:core_id	0
cpu_info:2:cpu_info2:state	on-line
cpu_info:3:cpu_info3:chip_id	0
cpu_info:3:cpu_info3:core_id	1
cpu_info:3:cpu_info3:state	on-line
`

func TestParseSunOSPhysicalCores(t *testing.T) {
	twoChips := strings.NewReplacer(
		"cpu_info2:chip_id\t0", "cpu_info2:chip_id\t1",
		"cpu_info3:chip_id\t0", "cpu_info3:chip_id\t1",
	).Replace(cpuInfo4CPU2Core)
	// The same host after `psradm -f 1 3`, which takes both threads of core 1 offline.
	coreOffline := strings.NewReplacer(
		"cpu_info1:state\ton-line", "cpu_info1:state\toff-line",
		"cpu_info3:state\ton-line", "cpu_info3:state\toff-line",
	).Replace(cpuInfo4CPU2Core)
	threadOffline := strings.Replace(cpuInfo4CPU2Core, "cpu_info3:state\ton-line", "cpu_info3:state\toff-line", 1)

	cases := map[string]struct {
		out  string
		want int
	}{
		"threads of one core count once":         {cpuInfo4CPU2Core, 2},
		"core IDs repeat on another chip":        {twoChips, 4},
		"a core with every thread offline":       {coreOffline, 1},
		"a core with one thread offline":         {threadOffline, 2},
		"no-intr processors run threads":         {strings.ReplaceAll(cpuInfo4CPU2Core, "on-line", "no-intr"), 2},
		"no state kstat":                         {"cpu_info:0:cpu_info0:chip_id\t0\ncpu_info:0:cpu_info0:core_id\t0\n", 1},
		"IDs of an offline processor not needed": {cpuInfo4CPU2Core + "cpu_info:4:cpu_info4:state\tpowered-off\n", 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, parseSunOSPhysicalCores([]byte(tc.out)))
		})
	}
}

// Without the IDs the physical count is unknown, which is 0 without an error, as on Linux. It must not
// fall back to the logical count.
func TestParseSunOSPhysicalCores_Unknown(t *testing.T) {
	for name, out := range map[string]string{
		"no output":       "",
		"all offline":     "cpu_info:0:cpu_info0:chip_id\t0\ncpu_info:0:cpu_info0:core_id\t0\ncpu_info:0:cpu_info0:state\toff-line\n",
		"no core_id":      strings.ReplaceAll(cpuInfo4CPU2Core, "core_id", "other"),
		"no chip_id":      strings.ReplaceAll(cpuInfo4CPU2Core, "chip_id", "other"),
		"one lacks an ID": strings.Replace(cpuInfo4CPU2Core, "cpu_info3:core_id", "cpu_info3:other", 1),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Zero(t, parseSunOSPhysicalCores([]byte(out)))
		})
	}
}
