// SPDX-License-Identifier: BSD-3-Clause

package mem

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixture is vm.swap_info_array from DragonFly 6.4.2 (amd64) with one
// 2 GiB swap partition, da0s1b, and three unused slots. swapinfo -k showed
// 2097152 1K-blocks, 0 used.
func TestParseDragonFlyXswdev(t *testing.T) {
	buf, err := os.ReadFile(filepath.Join("testdata", "dragonfly", "6.4-amd64", "vm.swap_info_array"))
	require.NoError(t, err)

	devs, err := parseDragonFlyXswdev(buf, binary.LittleEndian)
	require.NoError(t, err)
	assert.Equal(t, []dflySwapDev{{dev: 0x21e01, blksize: 4096, nblks: 524288, used: 0}}, devs)
}

func TestParseDragonFlyXswdevMalformed(t *testing.T) {
	buf, err := os.ReadFile(filepath.Join("testdata", "dragonfly", "6.4-amd64", "vm.swap_info_array"))
	require.NoError(t, err)

	for name, b := range map[string][]byte{
		"truncated":   buf[:47],
		"bad version": append([]byte{48, 0, 0, 0, 0, 0, 0, 0, 2}, buf[9:48]...),
		"bad size":    append([]byte{8}, buf[1:48]...),
	} {
		_, err := parseDragonFlyXswdev(b, binary.LittleEndian)
		assert.Error(t, err, name)
	}
}
