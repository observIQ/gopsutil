// SPDX-License-Identifier: BSD-3-Clause
package cpu

import "strings"

// parseSunOSPhysicalCores counts the physical cores with an online processor in the output of
// `kstat -p cpu_info:::/^chip_id$|^core_id$|^state$/`. Core IDs can repeat on another chip, so a core
// is a chip_id and core_id pair. As on Linux, a core whose threads are all offline is not counted, and the
// result is 0 where the topology is unknown because an online processor lacks an ID.
func parseSunOSPhysicalCores(out []byte) int {
	type processor struct{ chip, core, state string }
	procs := map[string]*processor{}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(line, "\t")
		flds := strings.Split(key, ":")
		if !ok || len(flds) != 4 || flds[0] != "cpu_info" {
			continue
		}
		p := procs[flds[1]]
		if p == nil {
			p = &processor{}
			procs[flds[1]] = p
		}
		value = strings.TrimSpace(value)
		switch flds[3] {
		case "chip_id":
			p.chip = value
		case "core_id":
			p.core = value
		case "state":
			p.state = value
		}
	}

	cores := map[[2]string]struct{}{}
	for _, p := range procs {
		switch p.state {
		case "", "on-line", "no-intr":
		default:
			continue
		}
		if p.chip == "" || p.core == "" {
			return 0
		}
		cores[[2]string{p.chip, p.core}] = struct{}{}
	}
	return len(cores)
}
