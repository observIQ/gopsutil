// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package mem

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSwapDevicesFromSwapInfo(t *testing.T) {
	fakeFreeBSDSysctls(t, freeBSDSysctls(), []xswdev{
		{Version: XSWDEV_VERSION, Dev: 0x73, NBlks: 262144, Used: 100},
		{Version: XSWDEV_VERSION, Dev: 0x80, NBlks: 1000},
	})
	orig := devName
	t.Cleanup(func() { devName = orig })
	devName = func(dev uint64) (string, error) {
		switch dev {
		case 0x73:
			return "gpt/swapfs", nil
		case 0x80:
			return "md0", nil
		}
		return "", fmt.Errorf("no device %#x", dev)
	}

	got, err := SwapDevices()
	require.NoError(t, err)
	assert.Equal(t, []*SwapDevice{
		{Name: "/dev/gpt/swapfs", UsedBytes: 100 * 4096, FreeBytes: (262144 - 100) * 4096},
		{Name: "/dev/md0", FreeBytes: 1000 * 4096},
	}, got)
}
