// SPDX-License-Identifier: BSD-3-Clause

package net

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The expected values are netstat -ibdnW's <Link#N> rows, taken right after
// each capture. lo0 matches exactly. On the network interface the send
// counters had moved by the ssh session's own output, so those come from the
// capture itself.
func TestParseFreeBSDIflist(t *testing.T) {
	for _, tc := range []struct {
		dir  string
		want []IOCountersStat
	}{
		{"15.1-amd64", []IOCountersStat{
			{Name: "vtnet0", PacketsRecv: 11686, BytesRecv: 15967519, PacketsSent: 2061, BytesSent: 291347},
			{Name: "lo0", PacketsRecv: 31, BytesRecv: 1852, PacketsSent: 31, BytesSent: 1852},
		}},
		{"14.5-amd64", []IOCountersStat{
			{Name: "vtnet0", PacketsRecv: 11855, BytesRecv: 16107607, PacketsSent: 2057, BytesSent: 298805},
			{Name: "lo0", PacketsRecv: 49, BytesRecv: 2772, PacketsSent: 49, BytesSent: 2772},
		}},
		{"15.1-arm64", []IOCountersStat{
			{Name: "lo0", PacketsRecv: 31, BytesRecv: 1852, PacketsSent: 31, BytesSent: 1852},
			{Name: "gve0", PacketsRecv: 10924, BytesRecv: 15027309, PacketsSent: 1989, BytesSent: 203044},
		}},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			got, err := parseFreeBSDIflist(freebsdFixtureDir(t, tc.dir, "net.route.iflist"), binary.LittleEndian)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseFreeBSDIflistCounters(t *testing.T) {
	// One RTM_IFINFO message with every counter set and a sockaddr_dl name.
	order := binary.BigEndian
	msg := make([]byte, 168+16)
	order.PutUint16(msg[0:], uint16(len(msg)))
	msg[2], msg[3] = 5, 14         // RTM_VERSION, RTM_IFINFO
	order.PutUint32(msg[4:], 0x10) // RTA_IFP
	for i, off := range []int{24, 32, 40, 48, 64, 72, 96, 104} {
		order.PutUint64(msg[16+off:], uint64(i+1))
	}
	sdl := msg[168:]
	sdl[0], sdl[1], sdl[5] = 16, 18, 3 // sdl_len, AF_LINK, sdl_nlen
	copy(sdl[8:], "em1")
	// Other routing messages, such as RTM_NEWADDR, are skipped.
	other := make([]byte, 20)
	order.PutUint16(other[0:], 20)
	other[2], other[3] = 5, 12

	got, err := parseFreeBSDIflist(append(append([]byte{}, other...), msg...), order)
	require.NoError(t, err)
	assert.Equal(t, []IOCountersStat{{
		Name: "em1", PacketsRecv: 1, Errin: 2, PacketsSent: 3, Errout: 4,
		BytesRecv: 5, BytesSent: 6, Dropin: 7, Dropout: 8,
	}}, got)

	_, err = parseFreeBSDIflist(msg[:100], order)
	require.Error(t, err, "truncated message")
	bad := append([]byte{}, msg...)
	order.PutUint16(bad[0:], 0)
	_, err = parseFreeBSDIflist(bad, order)
	require.Error(t, err, "zero-length message")
}

func freebsdFixtureDir(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "freebsd", dir, name))
	require.NoError(t, err)
	return b
}
