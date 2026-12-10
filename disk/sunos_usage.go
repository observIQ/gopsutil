// SPDX-License-Identifier: BSD-3-Clause
package disk

// sunosUsage builds a UsageStat from statvfs(2) values on illumos and Solaris, the way
// disk_unix.go does on Linux and the BSDs: Free is f_bavail (root-reserved blocks excluded),
// Used is f_blocks - f_bfree, and UsedPercent is Used/(Used+Free). The inode counts come
// from f_files and f_ffree; ZFS reports allocated plus available objects there.
func sunosUsage(path, fstype string, blocks, bfree, bavail, frsize, files, ffree uint64) *UsageStat {
	u := &UsageStat{
		Path:        path,
		Fstype:      fstype,
		Total:       blocks * frsize,
		Free:        bavail * frsize,
		InodesTotal: files,
		InodesFree:  ffree,
	}
	if blocks > bfree {
		u.Used = (blocks - bfree) * frsize
	}
	if u.Used+u.Free > 0 {
		u.UsedPercent = float64(u.Used) / float64(u.Used+u.Free) * 100.0
	}
	if files >= ffree {
		u.InodesUsed = files - ffree
	}
	if files > 0 {
		u.InodesUsedPercent = float64(u.InodesUsed) / float64(files) * 100.0
	}
	return u
}
