// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixture is kern.devstat.all from DragonFly 6.4.2 (amd64). The expected
// values were printed from the same buffer by a C program built against the
// host's sys/devicestat.h.
func TestParseDragonFlyDevstat(t *testing.T) {
	buf, err := os.ReadFile("testdata/dragonfly/6.4-amd64/kern.devstat.all")
	require.NoError(t, err)
	got, err := parseDragonFlyDevstat(buf, binary.LittleEndian)
	require.NoError(t, err)
	assert.Equal(t, []IOCountersStat{
		{Name: "da0", ReadCount: 1510, WriteCount: 21, ReadBytes: 98006032, WriteBytes: 1183744, IoTime: 477},
		{Name: "pass0"},
		{Name: "sg0"},
		{Name: "md0", ReadCount: 3, ReadBytes: 3072},
	}, got)
}

func TestParseDragonFlyDevstatMalformed(t *testing.T) {
	buf, err := os.ReadFile("testdata/dragonfly/6.4-amd64/kern.devstat.all")
	require.NoError(t, err)
	for name, b := range map[string][]byte{
		"no generation": buf[:4],
		"partial entry": buf[:len(buf)-1],
	} {
		_, err := parseDragonFlyDevstat(b, binary.LittleEndian)
		assert.Error(t, err, name)
	}
}
