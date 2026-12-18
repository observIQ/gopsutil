// SPDX-License-Identifier: BSD-3-Clause
package load

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// parseSunosForks sums the per-CPU sysfork and sysvfork counters of
// `kstat -p cpu::sys:sysfork cpu::sys:sysvfork`: the processes created since boot, the "forks" and
// "vforks" of vmstat -s.
func parseSunosForks(out []byte) (int, error) {
	var total int
	found := false
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		flds := strings.Fields(scanner.Text())
		if len(flds) != 2 || (!strings.HasSuffix(flds[0], ":sysfork") && !strings.HasSuffix(flds[0], ":sysvfork")) {
			continue
		}
		v, err := strconv.Atoi(flds[1])
		if err != nil {
			return 0, fmt.Errorf("kstat %s: %w", flds[0], err)
		}
		total += v
		found = true
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if !found {
		return 0, errors.New("kstat reported no sysfork or sysvfork counters")
	}
	return total, nil
}

// pr_lwp.pr_sname in the 64-bit psinfo_t (sys/procfs.h); see process/sunos_procfs.go.
const (
	sunosPsinfoSize  = 416
	sunosPsinfoSname = 288 + 26
)

// sunosProcCounts counts the processes in procDir and those whose representative lwp is on a CPU
// (O) or runnable (R). A process that exits while it is read is not counted.
func sunosProcCounts(procDir string) (total, running int, err error) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return 0, 0, err
	}
	for _, e := range entries {
		if _, err := strconv.ParseUint(e.Name(), 10, 32); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(procDir, e.Name(), "psinfo"))
		if err != nil {
			continue
		}
		total++
		if len(b) >= sunosPsinfoSize && (b[sunosPsinfoSname] == 'O' || b[sunosPsinfoSname] == 'R') {
			running++
		}
	}
	return total, running, nil
}
