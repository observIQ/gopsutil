// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package disk

import (
	"context"
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

const (
	// see sys/fstypes.h and `man 5 statvfs`
	MNT_RDONLY      = 0x00000001 /* read only filesystem */
	MNT_SYNCHRONOUS = 0x00000002 /* file system written synchronously */
	MNT_NOEXEC      = 0x00000004 /* can't exec from filesystem */
	MNT_NOSUID      = 0x00000008 /* don't honor setuid bits on fs */
	MNT_NODEV       = 0x00000010 /* don't interpret special files */
	MNT_ASYNC       = 0x00000040 /* file system written asynchronously */
	MNT_NOATIME     = 0x04000000 /* Never update access times in fs */
	MNT_SOFTDEP     = 0x80000000 /* Use soft dependencies */
)

// getvfsstat fills buf with the mounted file systems and returns how many it holds, or
// how many there are when buf is empty. Tests swap it.
var getvfsstat = func(buf []Statvfs) (int, error) {
	const stWait = 1 // ST_WAIT, see sys/fstypes.h
	var p unsafe.Pointer
	if len(buf) > 0 {
		p = unsafe.Pointer(&buf[0])
	}
	n, _, errno := unix.Syscall(
		483, // SYS___getvfsstat90 syscall
		uintptr(p),
		sizeOfStatvfs*uintptr(len(buf)),
		stWait,
	)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func PartitionsWithContext(_ context.Context, _ bool) ([]PartitionStat, error) {
	var ret []PartitionStat

	count, err := getvfsstat(nil)
	if err != nil {
		return ret, err
	}

	buf := make([]Statvfs, count)
	n, err := getvfsstat(buf)
	if err != nil {
		return ret, err
	}
	// In a chroot, the first call counts one entry more than the second one fills.
	buf = buf[:min(n, len(buf))]

	for i := range buf {
		stat := &buf[i]
		opts := []string{"rw"}
		if stat.Flag&MNT_RDONLY != 0 {
			opts = []string{"ro"}
		}
		if stat.Flag&MNT_SYNCHRONOUS != 0 {
			opts = append(opts, "sync")
		}
		if stat.Flag&MNT_NOEXEC != 0 {
			opts = append(opts, "noexec")
		}
		if stat.Flag&MNT_NOSUID != 0 {
			opts = append(opts, "nosuid")
		}
		if stat.Flag&MNT_NODEV != 0 {
			opts = append(opts, "nodev")
		}
		if stat.Flag&MNT_ASYNC != 0 {
			opts = append(opts, "async")
		}
		if stat.Flag&MNT_SOFTDEP != 0 {
			opts = append(opts, "softdep")
		}
		if stat.Flag&MNT_NOATIME != 0 {
			opts = append(opts, "noatime")
		}

		d := PartitionStat{
			Device:     common.ByteToString([]byte(stat.Mntfromname[:])),
			Mountpoint: common.ByteToString([]byte(stat.Mntonname[:])),
			Fstype:     common.ByteToString([]byte(stat.Fstypename[:])),
			Opts:       opts,
		}

		ret = append(ret, d)
	}

	return ret, nil
}

// IOCountersWithContext reads hw.iostats (HW_IOSTATS), asking the kernel for
// records of sizeOfIoSysctl bytes.
func IOCountersWithContext(_ context.Context, names ...string) (map[string]IOCountersStat, error) {
	buf, length, err := common.CallSyscall([]int32{6, 9, sizeOfIoSysctl}) // CTL_HW, HW_IOSTATS
	if err != nil {
		return nil, err
	}
	if length > uint64(len(buf)) {
		return nil, fmt.Errorf("hw.iostats: length %d past a %d-byte buffer", length, len(buf))
	}
	stats, err := parseIoSysctl(buf[:length], binary.NativeEndian)
	if err != nil {
		return nil, err
	}
	ret := make(map[string]IOCountersStat, len(stats))
	for i := range stats {
		if len(names) > 0 && !common.StringsHas(names, stats[i].Name) {
			continue
		}
		ret[stats[i].Name] = stats[i]
	}
	return ret, nil
}

func UsageWithContext(_ context.Context, path string) (*UsageStat, error) {
	stat := Statvfs{}
	flag := uint64(1) // ST_WAIT/MNT_WAIT, see sys/fstypes.h

	_path, e := unix.BytePtrFromString(path)
	if e != nil {
		return nil, e
	}

	_, _, err := unix.Syscall(
		484, // SYS___statvfs190, see sys/syscall.h
		uintptr(unsafe.Pointer(_path)),
		uintptr(unsafe.Pointer(&stat)),
		uintptr(unsafe.Pointer(&flag)),
	)
	if err != 0 {
		return nil, err
	}

	// frsize is the real block size on NetBSD. See discuss here: https://bugzilla.samba.org/show_bug.cgi?id=11810
	bsize := stat.Frsize
	ret := &UsageStat{
		Path:        path,
		Fstype:      getFsType(stat),
		Total:       (uint64(stat.Blocks) * uint64(bsize)),
		Free:        (uint64(stat.Bavail) * uint64(bsize)),
		InodesTotal: uint64(stat.Files),
		InodesFree:  uint64(stat.Ffree),
	}

	ret.InodesUsed = (ret.InodesTotal - ret.InodesFree)
	ret.InodesUsedPercent = (float64(ret.InodesUsed) / float64(ret.InodesTotal)) * 100.0
	ret.Used = (uint64(stat.Blocks) - uint64(stat.Bfree)) * uint64(bsize)
	ret.UsedPercent = (float64(ret.Used) / float64(ret.Total)) * 100.0

	return ret, nil
}

func getFsType(stat Statvfs) string {
	return common.ByteToString(stat.Fstypename[:])
}

func SerialNumberWithContext(_ context.Context, _ string) (string, error) {
	return "", common.ErrNotImplementedError
}

func LabelWithContext(_ context.Context, _ string) (string, error) {
	return "", common.ErrNotImplementedError
}
