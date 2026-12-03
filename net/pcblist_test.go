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

// The fixtures are little-endian: they come from amd64 hosts.
func freebsdFixture(t *testing.T, version, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "freebsd", version+"-amd64", name))
	require.NoError(t, err)
	return b
}

func freebsdFixtureConns(t *testing.T, version, list string, proto pcbProto, pid int32, maxConn int, skipUids bool) []ConnectionStat {
	t.Helper()
	pcbs, err := parseFreeBSDPcblist(freebsdFixture(t, version, list), binary.LittleEndian, proto)
	require.NoError(t, err)
	files, err := parseFreeBSDSocketFiles(freebsdFixture(t, version, "kern.file"), binary.LittleEndian)
	require.NoError(t, err)
	return freebsdConnections(pcbs, files, pid, maxConn, skipUids)
}

func statusCounts(pcbs []freebsdPcb) map[string]int {
	m := map[string]int{}
	for _, p := range pcbs {
		m[p.status]++
	}
	return m
}

// TestParseFreeBSDTCPPcblist checks the 14.5 fixture against netstat -an -p tcp
// taken at the same moment.
func TestParseFreeBSDTCPPcblist(t *testing.T) {
	for _, version := range []string{"14.5", "15.1"} {
		t.Run(version, func(t *testing.T) {
			pcbs, err := parseFreeBSDPcblist(freebsdFixture(t, version, "net.inet.tcp.pcblist"), binary.LittleEndian, pcbTCP)
			require.NoError(t, err)
			assert.Len(t, pcbs, 11)
			assert.Equal(t, map[string]int{"ESTABLISHED": 6, "LISTEN": 4, "CLOSE_WAIT": 1}, statusCounts(pcbs))
		})
	}
}

// TestFreeBSDTCPConnections checks the 14.5 fixture against sockstat -46
// taken at the same moment.
func TestFreeBSDTCPConnections(t *testing.T) {
	conns := freebsdFixtureConns(t, "14.5", "net.inet.tcp.pcblist", pcbTCP, 0, 0, true)
	assert.Len(t, conns, 12, "11 sockets, one of them shared by two sshd-session processes")
	for _, want := range []ConnectionStat{
		{Fd: 3, Family: freebsdAFInet, Type: freebsdSockStream, Laddr: Addr{"127.0.0.1", 7777}, Raddr: Addr{"0.0.0.0", 0}, Status: "LISTEN", Pid: 1146},
		{Fd: 4, Family: freebsdAFInet, Type: freebsdSockStream, Laddr: Addr{"127.0.0.1", 7777}, Raddr: Addr{"127.0.0.1", 43208}, Status: "ESTABLISHED", Pid: 1146},
		{Fd: 3, Family: freebsdAFInet, Type: freebsdSockStream, Laddr: Addr{"127.0.0.1", 43208}, Raddr: Addr{"127.0.0.1", 7777}, Status: "ESTABLISHED", Pid: 1153},
		{Fd: 3, Family: freebsdAFInet6, Type: freebsdSockStream, Laddr: Addr{"::1", 7778}, Raddr: Addr{"::", 0}, Status: "LISTEN", Pid: 1149},
		{Fd: 6, Family: freebsdAFInet6, Type: freebsdSockStream, Laddr: Addr{"::", 22}, Raddr: Addr{"::", 0}, Status: "LISTEN", Pid: 932},
		{Fd: 7, Family: freebsdAFInet, Type: freebsdSockStream, Laddr: Addr{"0.0.0.0", 22}, Raddr: Addr{"0.0.0.0", 0}, Status: "LISTEN", Pid: 932},
		{Fd: 7, Family: freebsdAFInet, Type: freebsdSockStream, Laddr: Addr{"10.128.0.106", 22}, Raddr: Addr{"192.0.2.44", 49004}, Status: "ESTABLISHED", Pid: 1140},
		{Fd: 7, Family: freebsdAFInet, Type: freebsdSockStream, Laddr: Addr{"10.128.0.106", 22}, Raddr: Addr{"192.0.2.44", 49004}, Status: "ESTABLISHED", Pid: 1142},
		{Fd: 5, Family: freebsdAFInet, Type: freebsdSockStream, Laddr: Addr{"10.128.0.106", 23852}, Raddr: Addr{"169.254.169.254", 80}, Status: "CLOSE_WAIT", Pid: 906},
	} {
		assert.Contains(t, conns, want)
	}

	withUids := freebsdFixtureConns(t, "14.5", "net.inet.tcp.pcblist", pcbTCP, 932, 0, false)
	require.Len(t, withUids, 2)
	for _, c := range withUids {
		assert.Equal(t, []int32{0}, c.Uids, "sshd runs as root")
	}

	assert.Len(t, freebsdFixtureConns(t, "14.5", "net.inet.tcp.pcblist", pcbTCP, 1146, 0, true), 2)
	assert.Len(t, freebsdFixtureConns(t, "14.5", "net.inet.tcp.pcblist", pcbTCP, 0, 3, true), 3)
	assert.Empty(t, freebsdFixtureConns(t, "14.5", "net.inet.tcp.pcblist", pcbTCP, 99999, 0, true))
}

// TestFreeBSDTCPConnections151 checks the 15.1 fixture against sockstat -46.
func TestFreeBSDTCPConnections151(t *testing.T) {
	conns := freebsdFixtureConns(t, "15.1", "net.inet.tcp.pcblist", pcbTCP, 0, 0, true)
	assert.Len(t, conns, 12)
	assert.Contains(t, conns, ConnectionStat{Fd: 4, Family: freebsdAFInet, Type: freebsdSockStream, Laddr: Addr{"127.0.0.1", 7777}, Raddr: Addr{"127.0.0.1", 25564}, Status: "ESTABLISHED", Pid: 1727})
	assert.Contains(t, conns, ConnectionStat{Fd: 7, Family: freebsdAFInet, Type: freebsdSockStream, Laddr: Addr{"10.128.0.105", 22}, Raddr: Addr{"192.0.2.44", 60016}, Status: "ESTABLISHED", Pid: 1723})
}

func TestFreeBSDUDPConnections(t *testing.T) {
	conns := freebsdFixtureConns(t, "14.5", "net.inet.udp.pcblist", pcbUDP, 0, 0, true)
	assert.Len(t, conns, 10)
	for _, want := range []ConnectionStat{
		{Fd: 3, Family: freebsdAFInet, Type: freebsdSockDgram, Laddr: Addr{"127.0.0.1", 7779}, Raddr: Addr{"0.0.0.0", 0}, Status: "NONE", Pid: 1150},
		// The kernel embeds the interface index in link-local addresses.
		{Fd: 25, Family: freebsdAFInet6, Type: freebsdSockDgram, Laddr: Addr{"fe80::1", 123}, Raddr: Addr{"::", 0}, Status: "NONE", Pid: 1024},
		{Fd: 22, Family: freebsdAFInet6, Type: freebsdSockDgram, Laddr: Addr{"fe80::4001:aff:fe80:6a", 123}, Raddr: Addr{"::", 0}, Status: "NONE", Pid: 1024},
		{Fd: 6, Family: freebsdAFInet6, Type: freebsdSockDgram, Laddr: Addr{"::", 514}, Raddr: Addr{"::", 0}, Status: "NONE", Pid: 794},
	} {
		assert.Contains(t, conns, want)
	}
}

func TestFreeBSDUnixConnections(t *testing.T) {
	pcbs, err := parseFreeBSDPcblist(freebsdFixture(t, "14.5", "net.local.stream.pcblist"), binary.LittleEndian, pcbUnix)
	require.NoError(t, err)
	assert.Len(t, pcbs, 6, "netstat -an -f unix lists 6 stream sockets")
	conns := freebsdFixtureConns(t, "14.5", "net.local.stream.pcblist", pcbUnix, 0, 0, true)
	assert.Len(t, conns, 8, "sockstat: two of the sockets are each held by two processes")
	assert.Contains(t, conns, ConnectionStat{Fd: 4, Family: freebsdAFUnix, Type: freebsdSockStream, Laddr: Addr{IP: "/var/run/devd.pipe"}, Status: "NONE", Pid: 592})
}

func TestFreeBSDTCPStatus(t *testing.T) {
	want := []string{"CLOSE", "LISTEN", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "CLOSE_WAIT", "FIN_WAIT1", "CLOSING", "LAST_ACK", "FIN_WAIT2", "TIME_WAIT"}
	for state, name := range want {
		assert.Equal(t, name, freebsdTCPStatus(int32(state)))
	}
	assert.Empty(t, freebsdTCPStatus(11))
}

func TestParseFreeBSDPcblistMalformed(t *testing.T) {
	buf := freebsdFixture(t, "14.5", "net.inet.tcp.pcblist")
	_, err := parseFreeBSDPcblist(buf[:len(buf)-100], binary.LittleEndian, pcbTCP)
	require.Error(t, err, "truncated")
	_, err = parseFreeBSDPcblist(buf, binary.LittleEndian, pcbUDP)
	require.Error(t, err, "tcp records read as udp")
	_, err = parseFreeBSDPcblist(nil, binary.LittleEndian, pcbTCP)
	require.Error(t, err, "empty")

	files := freebsdFixture(t, "14.5", "kern.file")
	_, err = parseFreeBSDSocketFiles(files[:len(files)-1], binary.LittleEndian)
	require.Error(t, err, "partial xfile")
}
