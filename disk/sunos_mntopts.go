// SPDX-License-Identifier: BSD-3-Clause
package disk

import (
	"slices"
	"strings"
)

// sunosMountOpts splits the option string of an mnttab(5) entry and makes sure that it has rw or ro,
// as every mount has on Linux. The kernel lists ro for each read-only mount(2), but a mount can have
// neither: the root file system, which the kernel mounts itself, and mounts made without options.
// Those get their mode from readOnly, the statvfs(2) flag. Network file systems do not call it, since
// statvfs waits for their server. They are rw, since the kernel would list ro.
func sunosMountOpts(opts, fstype string, readOnly func() (bool, error)) []string {
	var ret []string
	if opts != "" {
		ret = strings.Split(opts, ",")
	}
	if slices.Contains(ret, "rw") || slices.Contains(ret, "ro") {
		return ret
	}
	mode := "rw"
	network := strings.HasPrefix(fstype, "nfs") || fstype == "smbfs" || fstype == "autofs"
	if !network {
		if ro, err := readOnly(); err == nil && ro {
			mode = "ro"
		}
	}
	return append([]string{mode}, ret...)
}
