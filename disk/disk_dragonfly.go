// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package disk

import (
	"context"
	"encoding/binary"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// mountOpts maps statfs flags to mount(8) option names.
var mountOpts = []struct {
	flag uint32
	name string
}{
	{unix.MNT_SYNCHRONOUS, "sync"},
	{unix.MNT_NOEXEC, "noexec"},
	{unix.MNT_NOSUID, "nosuid"},
	{unix.MNT_NODEV, "nodev"},
	{unix.MNT_ASYNC, "async"},
	{unix.MNT_SUIDDIR, "suiddir"},
	{unix.MNT_SOFTDEP, "softdep"},
	{unix.MNT_NOSYMFOLLOW, "nosymfollow"},
	{unix.MNT_TRIM, "trim"},
	{unix.MNT_NOATIME, "noatime"},
	{unix.MNT_NOCLUSTERR, "noclusterr"},
	{unix.MNT_NOCLUSTERW, "noclusterw"},
	{unix.MNT_AUTOMOUNTED, "automounted"},
}

func PartitionsWithContext(_ context.Context, _ bool) ([]PartitionStat, error) {
	count, err := unix.Getfsstat(nil, unix.MNT_WAIT)
	if err != nil {
		return nil, err
	}
	fs := make([]unix.Statfs_t, count)
	n, err := unix.Getfsstat(fs, unix.MNT_WAIT)
	if err != nil {
		return nil, err
	}

	ret := make([]PartitionStat, 0, n)
	for i := range fs[:min(n, len(fs))] {
		stat := &fs[i]
		opts := []string{"rw"}
		flags := uint32(stat.Flags)
		if flags&unix.MNT_RDONLY != 0 {
			opts = []string{"ro"}
		}
		for _, o := range mountOpts {
			if flags&o.flag != 0 {
				opts = append(opts, o.name)
			}
		}
		ret = append(ret, PartitionStat{
			Device:     common.ByteToString(stat.Mntfromname[:]),
			Mountpoint: common.ByteToString(stat.Mntonname[:]),
			Fstype:     getFsType(*stat),
			Opts:       opts,
		})
	}
	return ret, nil
}

// IOCountersWithContext reads kern.devstat.all, the data iostat(8) shows.
func IOCountersWithContext(_ context.Context, names ...string) (map[string]IOCountersStat, error) {
	buf, err := unix.SysctlRaw("kern.devstat.all")
	if err != nil {
		return nil, err
	}
	stats, err := parseDragonFlyDevstat(buf, binary.NativeEndian)
	if err != nil {
		return nil, err
	}
	ret := make(map[string]IOCountersStat, len(stats))
	for i := range stats {
		name := stats[i].Name
		if len(names) > 0 && !common.StringsHas(names, name) {
			continue
		}
		ret[name] = stats[i]
	}
	return ret, nil
}

func getFsType(stat unix.Statfs_t) string {
	return common.ByteToString(stat.Fstypename[:])
}

func SerialNumberWithContext(_ context.Context, _ string) (string, error) {
	return "", common.ErrNotImplementedError
}

func LabelWithContext(_ context.Context, _ string) (string, error) {
	return "", common.ErrNotImplementedError
}
