// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris

package load

import (
	"bufio"
	"bytes"
	"context"
	"strconv"
	"strings"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func Avg() (*AvgStat, error) {
	return AvgWithContext(context.Background())
}

func AvgWithContext(ctx context.Context) (*AvgStat, error) {
	out, err := invoke.CommandWithContext(ctx, "kstat", "-p", "unix:0:system_misc:avenrun_*")
	if err != nil {
		return nil, err
	}

	avg := &AvgStat{}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		flds := strings.Fields(scanner.Text())
		if len(flds) < 2 {
			continue
		}
		var tgt *float64
		switch {
		case strings.HasSuffix(flds[0], ":avenrun_1min"):
			tgt = &avg.Load1
		case strings.HasSuffix(flds[0], ":avenrun_5min"):
			tgt = &avg.Load5
		case strings.HasSuffix(flds[0], ":avenrun_15min"):
			tgt = &avg.Load15
		default:
			continue
		}
		v, err := strconv.ParseInt(flds[1], 10, 64)
		if err != nil {
			return nil, err
		}
		*tgt = float64(v) / (1 << 8)
	}
	err = scanner.Err()
	if err != nil {
		return nil, err
	}

	return avg, nil
}

func Misc() (*MiscStat, error) {
	return MiscWithContext(context.Background())
}

// MiscWithContext counts the processes in /proc and those on a CPU or runnable, and reports the
// processes created since boot from the per-CPU fork kstats. ProcsBlocked stays 0: the kernel has
// no per-process uninterruptible wait state.
func MiscWithContext(ctx context.Context) (*MiscStat, error) {
	total, running, err := sunosProcCounts(common.HostProcWithContext(ctx))
	if err != nil {
		return nil, err
	}
	out, err := invoke.CommandWithContext(ctx, "kstat", "-p", "cpu::sys:sysfork", "cpu::sys:sysvfork")
	if err != nil {
		return nil, err
	}
	created, err := parseSunosForks(out)
	if err != nil {
		return nil, err
	}
	return &MiscStat{ProcsTotal: total, ProcsRunning: running, ProcsCreated: created}, nil
}
