// SPDX-License-Identifier: BSD-3-Clause
package cpu

import (
	"strconv"
	"strings"
)

// dmesgBoot holds the kernel messages of the last boot. Every user can read it.
const dmesgBoot = "/var/run/dmesg.boot"

// coreID identifies a core. Core IDs can repeat on another package.
type coreID struct{ pkg, core int }

// dmesgTopology returns the core of each CPU that the kernel printed the topology of. NetBSD and
// OpenBSD have no other interface for it that works without root:
//
//	cpu1: node 0, package 0, core 0, smt 1     NetBSD
//	cpu1: smt 1, core 0, package 0, type SP    OpenBSD, with pkg for package on arm64
//
// The messages can start with those of earlier boots, so the last line of a CPU counts.
func dmesgTopology(lines []string) map[int]coreID {
	topo := map[int]coreID{}
	for _, line := range lines {
		name, rest, _ := strings.Cut(line, ": ")
		num, ok := strings.CutPrefix(name, "cpu")
		if !ok {
			continue
		}
		cpu, err := strconv.Atoi(num)
		if err != nil {
			continue
		}
		ids := map[string]int{}
		for _, field := range strings.Split(rest, ",") {
			if f := strings.Fields(field); len(f) == 2 {
				if n, err := strconv.Atoi(f[1]); err == nil {
					ids[f[0]] = n
				}
			}
		}
		pkg, okPkg := ids["package"]
		if !okPkg {
			pkg, okPkg = ids["pkg"]
		}
		core, okCore := ids["core"]
		if okPkg && okCore {
			topo[cpu] = coreID{pkg: pkg, core: core}
		}
	}
	return topo
}

// countCores returns the number of cores that the online CPUs belong to. As on Linux, it is 0 where that
// is unknown, never the number of CPUs.
func countCores(online []int, topo map[int]coreID) int {
	if len(online) == 1 {
		return 1
	}
	cores := map[coreID]struct{}{}
	for _, cpu := range online {
		id, ok := topo[cpu]
		if !ok {
			return 0
		}
		cores[id] = struct{}{}
	}
	return len(cores)
}
