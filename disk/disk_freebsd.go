// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package disk

import (
	"bytes"
	"context"
	"encoding/binary"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// getfsstat is swapped in tests.
var getfsstat = unix.Getfsstat

// PartitionsWithContext returns disk partition.
// 'all' argument is ignored, see: https://github.com/giampaolo/psutil/issues/906
func PartitionsWithContext(_ context.Context, _ bool) ([]PartitionStat, error) {
	var ret []PartitionStat

	// get length
	count, err := getfsstat(nil, unix.MNT_WAIT)
	if err != nil {
		return ret, err
	}

	fs := make([]unix.Statfs_t, count)
	n, err := getfsstat(fs, unix.MNT_WAIT)
	if err != nil {
		return ret, err
	}
	// Fewer than counted when a file system was unmounted in between.
	fs = fs[:min(n, len(fs))]

	for i := range fs {
		stat := &fs[i]
		opts := []string{"rw"}
		if stat.Flags&unix.MNT_RDONLY != 0 {
			opts = []string{"ro"}
		}
		if stat.Flags&unix.MNT_SYNCHRONOUS != 0 {
			opts = append(opts, "sync")
		}
		if stat.Flags&unix.MNT_NOEXEC != 0 {
			opts = append(opts, "noexec")
		}
		if stat.Flags&unix.MNT_NOSUID != 0 {
			opts = append(opts, "nosuid")
		}
		if stat.Flags&unix.MNT_UNION != 0 {
			opts = append(opts, "union")
		}
		if stat.Flags&unix.MNT_ASYNC != 0 {
			opts = append(opts, "async")
		}
		if stat.Flags&unix.MNT_SUIDDIR != 0 {
			opts = append(opts, "suiddir")
		}
		if stat.Flags&unix.MNT_SOFTDEP != 0 {
			opts = append(opts, "softdep")
		}
		if stat.Flags&unix.MNT_NOSYMFOLLOW != 0 {
			opts = append(opts, "nosymfollow")
		}
		if stat.Flags&unix.MNT_GJOURNAL != 0 {
			opts = append(opts, "gjournal")
		}
		if stat.Flags&unix.MNT_MULTILABEL != 0 {
			opts = append(opts, "multilabel")
		}
		if stat.Flags&unix.MNT_ACLS != 0 {
			opts = append(opts, "acls")
		}
		if stat.Flags&unix.MNT_NOATIME != 0 {
			opts = append(opts, "noatime")
		}
		if stat.Flags&unix.MNT_NOCLUSTERR != 0 {
			opts = append(opts, "noclusterr")
		}
		if stat.Flags&unix.MNT_NOCLUSTERW != 0 {
			opts = append(opts, "noclusterw")
		}
		if stat.Flags&unix.MNT_NFS4ACLS != 0 {
			opts = append(opts, "nfsv4acls")
		}

		d := PartitionStat{
			Device:     common.ByteToString(stat.Mntfromname[:]),
			Mountpoint: common.ByteToString(stat.Mntonname[:]),
			Fstype:     common.ByteToString(stat.Fstypename[:]),
			Opts:       opts,
		}

		ret = append(ret, d)
	}

	return ret, nil
}

func IOCountersWithContext(ctx context.Context, names ...string) (map[string]IOCountersStat, error) {
	// statinfo->devinfo->devstat
	// /usr/include/devinfo.h
	ret := make(map[string]IOCountersStat)

	r, err := unix.Sysctl("kern.devstat.all")
	if err != nil {
		return nil, err
	}
	buf := []byte(r)
	length := len(buf)

	count := int(uint64(length) / uint64(sizeOfdevstat))

	buf = buf[8:] // devstat.all has version in the head.
	present := make(map[string]struct{}, count)
	// parse buf to devstat
	for i := 0; i < count; i++ {
		b := buf[i*sizeOfdevstat : i*sizeOfdevstat+sizeOfdevstat]
		d, err := parsedevstat(b)
		if err != nil {
			continue
		}
		un := strconv.Itoa(int(d.Unit_number))
		name := common.IntToString(d.Device_name[:]) + un
		present[name] = struct{}{}

		if len(names) > 0 && !common.StringsHas(names, name) {
			continue
		}

		ds := countersFromDevstat(d, name)
		ds.SerialNumber = cachedSerialNumber(ctx, name)
		ret[name] = ds
	}
	pruneSerialCache(present)

	return ret, nil
}

// countersFromDevstat converts one devstat record to an IOCountersStat.
func countersFromDevstat(d devstat, name string) IOCountersStat {
	return IOCountersStat{
		ReadCount:  d.Operations[devstat_READ],
		WriteCount: d.Operations[devstat_WRITE],
		ReadBytes:  d.Bytes[devstat_READ],
		WriteBytes: d.Bytes[devstat_WRITE],
		ReadTime:   uint64(d.Duration[devstat_READ].Compute() * 1000),
		WriteTime:  uint64(d.Duration[devstat_WRITE].Compute() * 1000),
		IoTime:     uint64(d.Busy_time.Compute() * 1000),
		// Both counters are uint32 and wrap, so subtract before widening.
		IopsInProgress: uint64(d.Start_count - d.End_count),
		Name:           name,
	}
}

// serialNumberLookup parses the whole GEOM tree, so IOCounters caches its
// answer per device instead of parsing it for every device on every call.
var (
	serialNumberLookup = SerialNumberWithContext
	serialCacheMu      sync.Mutex
	serialCache        = map[string]string{}
)

// cachedSerialNumber returns the device's serial number, looking it up only the
// first time a device is seen. A failed lookup is cached as "", since devices
// that are not DISK geoms (pass, cd) would otherwise be looked up on every
// call.
func cachedSerialNumber(ctx context.Context, name string) string {
	serialCacheMu.Lock()
	serial, ok := serialCache[name]
	serialCacheMu.Unlock()
	if ok {
		return serial
	}
	serial, _ = serialNumberLookup(ctx, name)
	serialCacheMu.Lock()
	serialCache[name] = serial
	serialCacheMu.Unlock()
	return serial
}

// pruneSerialCache drops devices that are gone, so a new disk that reuses a
// device name gets its own serial number.
func pruneSerialCache(present map[string]struct{}) {
	serialCacheMu.Lock()
	defer serialCacheMu.Unlock()
	for name := range serialCache {
		if _, ok := present[name]; !ok {
			delete(serialCache, name)
		}
	}
}

func resetSerialCache() {
	serialCacheMu.Lock()
	defer serialCacheMu.Unlock()
	clear(serialCache)
}

func (b bintime) Compute() float64 {
	bintimeScale := 5.42101086242752217003726400434970855712890625e-20
	return float64(b.Sec) + float64(b.Frac)*bintimeScale
}

// BT2LD(time)     ((long double)(time).sec + (time).frac * BINTIME_SCALE)

func parsedevstat(buf []byte) (devstat, error) {
	var ds devstat
	br := bytes.NewReader(buf)
	if err := binary.Read(br, binary.NativeEndian, &ds); err != nil {
		return ds, err
	}

	return ds, nil
}

func getFsType(stat unix.Statfs_t) string {
	return common.ByteToString(stat.Fstypename[:])
}

// SerialNumberWithContext returns the disk's ident from kern.geom.confxml,
// the value geom disk list prints, without running geom.
func SerialNumberWithContext(_ context.Context, name string) (string, error) {
	confxml, err := unix.SysctlRaw("kern.geom.confxml")
	if err != nil {
		return "", err
	}
	return geomDiskIdent(confxml, name)
}

func LabelWithContext(_ context.Context, _ string) (string, error) {
	return "", common.ErrNotImplementedError
}
