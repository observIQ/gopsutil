// SPDX-License-Identifier: BSD-3-Clause
package disk

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/internal/common"
)

var kstatSplit = regexp.MustCompile(`[:\s]+`)

// sunosIOCounters parses the kstat_io statistics that `kstat -c disk -p` prints on illumos and
// Solaris. A request waits first (wcnt, wlentime) and then runs on the disk (rcnt, rlentime):
//
//   - rtime is the time that at least one request was running, so it is IoTime. It is also the
//     busy time (%b) of iostat(8).
//   - wlentime and rlentime are the number of requests multiplied by the time that they waited or
//     ran. Linux counts a request from its start to its end, so WeightedIO is the sum of the two.
//   - wcnt and rcnt are the requests that wait or run now. Together they are IopsInProgress.
//
// The kernel keeps no time for reads and writes separately, so ReadTime and WriteTime stay 0.
// Solaris prints the times in seconds and illumos in nanoseconds.
func sunosIOCounters(kstatOut string, seconds bool, names []string) (map[string]IOCountersStat, error) {
	ret := make(map[string]IOCountersStat)
	weighted := make(map[string]time.Duration)

	for _, line := range strings.Split(kstatOut, "\n") {
		// module:instance:name:statistic<TAB>value
		fields := kstatSplit.Split(strings.TrimSpace(line), -1)
		if len(fields) != 5 {
			continue
		}
		name, stat, value := fields[2], fields[3], fields[4]
		if len(names) > 0 && !common.StringsHas(names, name) {
			continue
		}

		var count uint64
		var duration time.Duration
		var err error
		switch stat {
		case "rtime", "wlentime", "rlentime":
			duration, err = sunosKstatTime(value, seconds)
		case "nread", "nwritten", "reads", "writes", "wcnt", "rcnt":
			count, err = strconv.ParseUint(value, 10, 64)
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cannot parse %s of %s: %w", stat, name, err)
		}

		d := ret[name]
		d.Name = name
		switch stat {
		case "nread":
			d.ReadBytes = count
		case "nwritten":
			d.WriteBytes = count
		case "reads":
			d.ReadCount = count
		case "writes":
			d.WriteCount = count
		case "wcnt", "rcnt":
			d.IopsInProgress += count
		case "rtime":
			d.IoTime = uint64(duration.Milliseconds())
		case "wlentime", "rlentime":
			weighted[name] += duration
			d.WeightedIO = uint64(weighted[name].Milliseconds())
		}
		ret[name] = d
	}

	return ret, nil
}

func sunosKstatTime(value string, seconds bool) (time.Duration, error) {
	if !seconds {
		ns, err := strconv.ParseInt(value, 10, 64)
		return time.Duration(ns), err
	}
	s, err := strconv.ParseFloat(value, 64)
	return time.Duration(math.Round(s * float64(time.Second))), err
}
