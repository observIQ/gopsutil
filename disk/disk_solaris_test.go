// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris

package disk

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func TestPartitionsMountMode(t *testing.T) {
	parts, err := Partitions(true)
	require.NoError(t, err)
	root := false
	for _, p := range parts {
		t.Logf("%s %s %v", p.Mountpoint, p.Fstype, p.Opts)
		assert.NotEqual(t, common.StringsHas(p.Opts, "rw"), common.StringsHas(p.Opts, "ro"),
			"%s must have one of rw and ro: %v", p.Mountpoint, p.Opts)
		root = root || p.Mountpoint == "/"
	}
	assert.True(t, root, "no / in %v", parts)
}

// Where mnttab(5) has rw or ro, statvfs(2) agrees with it.
func TestStatvfsReadOnlyMatchesMnttab(t *testing.T) {
	b, err := os.ReadFile(_MNTTAB)
	require.NoError(t, err)
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		flds := strings.Split(line, "\t")
		opts := strings.Split(flds[3], ",")
		ro := common.StringsHas(opts, "ro")
		if flds[2] != "zfs" && flds[2] != "ufs" || !ro && !common.StringsHas(opts, "rw") {
			continue
		}
		got, err := statvfsReadOnly(flds[1])
		if err != nil {
			t.Logf("skipping %s: %v", flds[1], err)
			continue
		}
		assert.Equal(t, ro, got, flds[1])
		checked++
	}
	t.Logf("checked %d mounts", checked)
}
