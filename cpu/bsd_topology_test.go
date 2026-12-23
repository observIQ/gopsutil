// SPDX-License-Identifier: BSD-3-Clause
package cpu

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// From /var/run/dmesg.boot on hosts with one core and two threads.
const (
	dmesgOpenBSD80 = `cpu0 at mainbus0: apid 0 (boot processor)
cpu0: Intel(R) Xeon(R) CPU @ 2.80GHz, 2800.30 MHz, 06-55-07, patch ffffffff
cpu0: smt 0, core 0, package 0, type P
cpu1 at mainbus0: apid 1 (application processor)
cpu1: smt 1, core 0, package 0, type SP
`
	dmesgNetBSD111 = `cpu0 at mainbus0 apid 0
cpu0: Use lfence to serialize rdtsc
cpu0: Intel(R) Xeon(R) CPU @ 2.80GHz, id 0x50657
cpu0: node 0, package 0, core 0, smt 0
cpu1 at mainbus0 apid 1
cpu1: Intel(R) Xeon(R) CPU @ 2.80GHz, id 0x50657
cpu1: node 0, package 0, core 0, smt 1
`
)

func TestDmesgCores(t *testing.T) {
	cases := map[string]struct {
		dmesg  string
		online []int
		want   int
	}{
		"OpenBSD, both threads":  {dmesgOpenBSD80, []int{0, 1}, 1},
		"OpenBSD, SMT off":       {dmesgOpenBSD80, []int{0}, 1},
		"NetBSD, both threads":   {dmesgNetBSD111, []int{0, 1}, 1},
		"NetBSD on arm64":        {"cpu0: package 0, core 0, smt 0, numa 0\ncpu1: package 0, core 1, smt 0, numa 0\n", []int{0, 1}, 2},
		"OpenBSD on arm64":       {"cpu0: smt 0, core 0, pkg 0 \ncpu1: smt 0, core 1, pkg 0 \n", []int{0, 1}, 2},
		"core IDs repeat":        {"cpu0: smt 0, core 0, package 0\ncpu1: smt 0, core 0, package 1\n", []int{0, 1}, 2},
		"a core is offline":      {"cpu0: smt 0, core 0, package 0\ncpu1: smt 0, core 1, package 0\ncpu2: smt 0, core 2, package 0\n", []int{0, 2}, 2},
		"two boots in the file":  {"cpu0: smt 0, core 0, package 0\ncpu1: smt 0, core 1, package 0\nsyncing disks... done\n" + dmesgOpenBSD80, []int{0, 1}, 1},
		"CPU 10 is not CPU 1":    {"cpu1: smt 0, core 1, package 0\ncpu10: smt 0, core 5, package 0\n", []int{1, 10}, 2},
		"one CPU is one core":    {"", []int{0}, 1},
		"no topology is unknown": {"cpu0 at mainbus0\ncpu1 at mainbus0\n", []int{0, 1}, 0},
		"one CPU has no IDs":     {"cpu0: smt 0, core 0, package 0\n", []int{0, 1}, 0},
		"no CPUs":                {dmesgOpenBSD80, nil, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, countCores(tc.online, dmesgTopology(strings.Split(tc.dmesg, "\n"))))
		})
	}
}
