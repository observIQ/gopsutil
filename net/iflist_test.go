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
			got, err := parseIflist(freebsdFixtureDir(t, tc.dir, "net.route.iflist"), binary.LittleEndian, freebsdIflist)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// The expected values are netstat -inbd's <Link> rows, taken right after each
// capture. The receive counters match exactly. On the network interface the
// send counters had moved by the ssh session's own output, so those come from
// the capture itself. netstat shows NetBSD's vioif0 as "vioif" (it truncates
// names) and OpenBSD's down enc0 as "enc0*".
func TestParseOpenBSDNetBSDIflist(t *testing.T) {
	for _, tc := range []struct {
		path   string
		layout iflistLayout
		want   []IOCountersStat
	}{
		{"openbsd/8.0-amd64", openbsdIflist, []IOCountersStat{
			{Name: "lo0"},
			{Name: "vio0", PacketsRecv: 5887, BytesRecv: 30809475, PacketsSent: 5885, BytesSent: 552352},
			{Name: "enc0"},
			{Name: "pflog0"},
		}},
		{"netbsd/11.1-amd64", netbsdIflist, []IOCountersStat{
			{Name: "vioif0", PacketsRecv: 28869, BytesRecv: 39454165, PacketsSent: 18449, BytesSent: 1362298},
			{Name: "lo0"},
		}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("testdata", tc.path, "net.route.iflist"))
			require.NoError(t, err)
			got, err := parseIflist(b, binary.LittleEndian, tc.layout)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// ifinfoMsg builds one RTM_IFINFO message for layout l, with counter i+1 at
// each counter offset, followed by a sockaddr_dl naming the interface.
func ifinfoMsg(order binary.ByteOrder, l iflistLayout, hdr int, name string) []byte {
	msg := make([]byte, hdr+16)
	order.PutUint16(msg[0:], uint16(len(msg)))
	msg[2], msg[3] = l.version, l.ifinfo
	if l.hdrlen != 0 {
		order.PutUint16(msg[l.hdrlen:], uint16(hdr))
	}
	order.PutUint32(msg[l.addrs:], 0x10) // RTA_IFP
	for i, off := range []int{l.ipackets, l.ierrors, l.opackets, l.oerrors, l.ibytes, l.obytes, l.iqdrops, l.oqdrops} {
		if off != 0 {
			order.PutUint64(msg[off:], uint64(i+1))
		}
	}
	sdl := msg[hdr:]
	sdl[0], sdl[1], sdl[5] = 16, 18, byte(len(name)) // sdl_len, AF_LINK, sdl_nlen
	copy(sdl[8:], name)
	return msg
}

func TestParseIflistLayouts(t *testing.T) {
	order := binary.BigEndian
	all := IOCountersStat{
		PacketsRecv: 1, Errin: 2, PacketsSent: 3, Errout: 4,
		BytesRecv: 5, BytesSent: 6, Dropin: 7, Dropout: 8,
	}
	noOqdrops := all
	noOqdrops.Dropout = 0
	for _, tc := range []struct {
		name   string
		layout iflistLayout
		hdr    int
		want   IOCountersStat
	}{
		{"freebsd", freebsdIflist, 168, all},
		// On OpenBSD the sockaddrs start at ifm_hdrlen, which varies by arch.
		{"openbsd", openbsdIflist, 168, all},
		{"openbsd ifm_hdrlen", openbsdIflist, 176, all},
		{"netbsd", netbsdIflist, 152, noOqdrops},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseIflist(ifinfoMsg(order, tc.layout, tc.hdr, "em1"), order, tc.layout)
			require.NoError(t, err)
			want := tc.want
			want.Name = "em1"
			assert.Equal(t, []IOCountersStat{want}, got)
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

	got, err := parseIflist(append(append([]byte{}, other...), msg...), order, freebsdIflist)
	require.NoError(t, err)
	assert.Equal(t, []IOCountersStat{{
		Name: "em1", PacketsRecv: 1, Errin: 2, PacketsSent: 3, Errout: 4,
		BytesRecv: 5, BytesSent: 6, Dropin: 7, Dropout: 8,
	}}, got)

	_, err = parseIflist(msg[:100], order, freebsdIflist)
	require.Error(t, err, "truncated message")
	bad := append([]byte{}, msg...)
	order.PutUint16(bad[0:], 0)
	_, err = parseIflist(bad, order, freebsdIflist)
	require.Error(t, err, "zero-length message")
}

func freebsdFixtureDir(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "freebsd", dir, name))
	require.NoError(t, err)
	return b
}

// The fixture is NET_RT_IFLIST from DragonFly 6.4.2 (amd64). The expected
// values were printed from the same buffer by a C program built against the
// host's net/if.h. DragonFly's vtnet driver leaves the link-level packet
// counters at 0, and netstat -ibn shows 0 too.
func TestParseDragonFlyIflist(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "dragonfly", "6.4-amd64", "net.route.iflist"))
	require.NoError(t, err)
	got, err := parseIflist(b, binary.LittleEndian, dragonflyIflist)
	require.NoError(t, err)
	assert.Equal(t, []IOCountersStat{
		{Name: "vtnet0", BytesRecv: 15756910, BytesSent: 236584},
		{Name: "lo0"},
	}, got)
}
