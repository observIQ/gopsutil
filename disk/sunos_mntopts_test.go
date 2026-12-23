// SPDX-License-Identifier: BSD-3-Clause
package disk

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Every mount has exactly one of rw and ro, as on Linux. The option strings are mnttab(5) entries
// from OmniOS, OpenIndiana, SmartOS and Oracle Solaris hosts.
func TestSunOSMountOpts(t *testing.T) {
	flag := func(ro bool) func() (bool, error) { return func() (bool, error) { return ro, nil } }
	unread := func() (bool, error) {
		t.Error("statvfs called for a mount that does not need it")
		return false, nil
	}
	cases := map[string]struct {
		opts, fstype string
		readOnly     func() (bool, error)
		want         []string
	}{
		"root has neither, writable":   {"dev=4310002", "zfs", flag(false), []string{"rw", "dev=4310002"}},
		"root has neither, read-only":  {"dev=4310002", "zfs", flag(true), []string{"ro", "dev=4310002"}},
		"tmpfs":                        {"xattr,dev=8b80002", "tmpfs", flag(false), []string{"rw", "xattr", "dev=8b80002"}},
		"rw kept":                      {"rw,devices,setuid,atime,dev=4310004", "zfs", unread, []string{"rw", "devices", "setuid", "atime", "dev=4310004"}},
		"ro kept":                      {"ro,intr,largefiles,dev=900040", "ufs", unread, []string{"ro", "intr", "largefiles", "dev=900040"}},
		"ro kept after others":         {"nosuid,ro,dev=1", "ufs", unread, []string{"nosuid", "ro", "dev=1"}},
		"similar names are not a mode": {"nonbmand,rstchown,dev=1", "zfs", flag(false), []string{"rw", "nonbmand", "rstchown", "dev=1"}},
		"no options":                   {"", "zfs", flag(false), []string{"rw"}},
		"statvfs fails":                {"dev=1", "zfs", func() (bool, error) { return false, errors.New("EACCES") }, []string{"rw", "dev=1"}},
		// statvfs of a network mount waits for its server.
		"nfs":    {"vers=3,xattr,dev=8f00001", "nfs", unread, []string{"rw", "vers=3", "xattr", "dev=8f00001"}},
		"smbfs":  {"dev=1", "smbfs", unread, []string{"rw", "dev=1"}},
		"autofs": {"indirect,ignore,nobrowse,dev=8bc0002", "autofs", unread, []string{"rw", "indirect", "ignore", "nobrowse", "dev=8bc0002"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, sunosMountOpts(tc.opts, tc.fstype, tc.readOnly))
		})
	}
}
