// SPDX-License-Identifier: BSD-3-Clause
package disk

// sunosUsage builds a UsageStat from statvfs(2) values on illumos and Solaris. The inode
// counts come from f_files and f_ffree; ZFS reports allocated plus available objects there.
func sunosUsage(path, fstype string, blocks, bfree, frsize, files, ffree uint64) *UsageStat {
	u := &UsageStat{
		Path:        path,
		Fstype:      fstype,
		Total:       blocks * frsize,
		Free:        bfree * frsize,
		Used:        (blocks - bfree) * frsize,
		InodesTotal: files,
		InodesFree:  ffree,
	}
	if u.Total > 0 {
		u.UsedPercent = float64(u.Used) / float64(u.Total) * 100.0
	}
	if files >= ffree {
		u.InodesUsed = files - ffree
	}
	if files > 0 {
		u.InodesUsedPercent = float64(u.InodesUsed) / float64(files) * 100.0
	}
	return u
}
