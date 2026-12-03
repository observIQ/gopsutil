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

func onFixture(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", dir, name))
	require.NoError(t, err)
	return b
}

func countConns(conns []ConnectionStat, match func(ConnectionStat) bool) int {
	n := 0
	for _, c := range conns {
		if match(c) {
			n++
		}
	}
	return n
}

// The NetBSD fixtures were captured by a process (pid 6655, uid 1001) holding
// a TCP listener on 127.0.0.1:40001 (fd 3), both ends of a connection to it
// (fds 4 and 5), a TCP listener on [::1]:40002 (fd 6) and UDP sockets on
// 127.0.0.1:40003 (fd 7) and [::1]:40004 (fd 8). The expected values match
// netstat -na and fstat taken at the same time. The ssh peer's address is
// replaced with 192.0.2.44.
func TestNetBSDConnectionFixtures(t *testing.T) {
	const dir = "netbsd/11.1-amd64"
	files, err := parseNetBSDSocketFiles(onFixture(t, dir, "kern.file2"), binary.LittleEndian)
	require.NoError(t, err)
	conns := func(list string) []ConnectionStat {
		pcbs, err := parseNetBSDPcblist(onFixture(t, dir, list), binary.LittleEndian)
		require.NoError(t, err)
		return bsdConnections(pcbs, files, 0, 0, false)
	}
	self := []int32{1001}
	root := []int32{0}

	tcp := conns("net.inet.tcp.pcblist")
	for _, want := range []ConnectionStat{
		{Fd: 3, Family: 2, Type: 1, Laddr: Addr{"127.0.0.1", 40001}, Raddr: Addr{"0.0.0.0", 0}, Status: "LISTEN", Uids: self, Pid: 6655},
		{Fd: 4, Family: 2, Type: 1, Laddr: Addr{"127.0.0.1", 65341}, Raddr: Addr{"127.0.0.1", 40001}, Status: "ESTABLISHED", Uids: self, Pid: 6655},
		{Fd: 5, Family: 2, Type: 1, Laddr: Addr{"127.0.0.1", 40001}, Raddr: Addr{"127.0.0.1", 65341}, Status: "ESTABLISHED", Uids: self, Pid: 6655},
		// sshd's privileged and unprivileged processes share the session socket.
		{Fd: 7, Family: 2, Type: 1, Laddr: Addr{"10.128.0.117", 22}, Raddr: Addr{"192.0.2.44", 45170}, Status: "ESTABLISHED", Uids: root, Pid: 7100},
		{Fd: 7, Family: 2, Type: 1, Laddr: Addr{"10.128.0.117", 22}, Raddr: Addr{"192.0.2.44", 45170}, Status: "ESTABLISHED", Uids: root, Pid: 7284},
		// No process holds a TIME_WAIT socket.
		{Family: 2, Type: 1, Laddr: Addr{"10.128.0.117", 65342}, Raddr: Addr{"169.254.169.254", 80}, Status: "TIME_WAIT"},
	} {
		assert.Contains(t, tcp, want)
	}
	assert.Len(t, tcp, 10) // 9 sockets, one held twice
	assert.Equal(t, 4, countConns(tcp, func(c ConnectionStat) bool { return c.Status == "TIME_WAIT" && c.Pid == 0 }))

	assert.Contains(t, conns("net.inet6.tcp6.pcblist"),
		ConnectionStat{Fd: 6, Family: 24, Type: 1, Laddr: Addr{"::1", 40002}, Raddr: Addr{"::", 0}, Status: "LISTEN", Uids: self, Pid: 6655})
	assert.Contains(t, conns("net.inet.udp.pcblist"),
		ConnectionStat{Fd: 7, Family: 2, Type: 2, Laddr: Addr{"127.0.0.1", 40003}, Raddr: Addr{"0.0.0.0", 0}, Status: "NONE", Uids: self, Pid: 6655})
	udp6 := conns("net.inet6.udp6.pcblist")
	assert.Contains(t, udp6,
		ConnectionStat{Fd: 8, Family: 24, Type: 2, Laddr: Addr{"::1", 40004}, Raddr: Addr{"::", 0}, Status: "NONE", Uids: self, Pid: 6655})
	// The kernel's zone index is not part of a link-local address.
	assert.Contains(t, udp6,
		ConnectionStat{Fd: 24, Family: 24, Type: 2, Laddr: Addr{"fe80::1", 123}, Raddr: Addr{"::", 0}, Status: "NONE", Uids: root, Pid: 951})

	assert.Contains(t, conns("net.local.stream.pcblist"),
		ConnectionStat{Fd: 3, Family: 1, Type: 1, Laddr: Addr{IP: "/var/run/dhcpcd/sock"}, Status: "NONE", Uids: root, Pid: 424})
	dgram := conns("net.local.dgram.pcblist")
	assert.Contains(t, dgram,
		ConnectionStat{Fd: 3, Family: 1, Type: 2, Laddr: Addr{IP: "/var/run/log"}, Status: "NONE", Uids: root, Pid: 596})
	assert.Contains(t, dgram,
		ConnectionStat{Fd: 3, Family: 1, Type: 2, Raddr: Addr{IP: "/var/run/log"}, Status: "NONE", Uids: root, Pid: 951})
	seq := conns("net.local.seqpacket.pcblist")
	assert.Len(t, seq, 13) // 10 sockets, one held by four processes
	for _, c := range seq {
		assert.Equal(t, uint32(5), c.Type)
	}

	_, err = parseNetBSDPcblist(make([]byte, sizeOfKinfoPcb+1), binary.LittleEndian)
	require.Error(t, err)
	_, err = parseNetBSDSocketFiles(make([]byte, sizeOfNetBSDKinfoFile-1), binary.LittleEndian)
	require.Error(t, err)
}

// The OpenBSD fixtures were captured by a process (pid 54150, uid 1001)
// holding the same kinds of sockets on ports 41001 to 41004, plus a unix
// listener on /tmp/g28b.sock (fd 9). kern.file lists every process's
// descriptors; kern.file.byfile lists every socket once. The expected
// values match netstat -na and fstat taken at the same time. The ssh peer's
// address is replaced with 192.0.2.44.
func TestOpenBSDConnectionFixtures(t *testing.T) {
	const dir = "openbsd/8.0-amd64"
	held, err := parseOpenBSDSockets(onFixture(t, dir, "kern.file"), binary.LittleEndian)
	require.NoError(t, err)
	all, err := parseOpenBSDSockets(onFixture(t, dir, "kern.file.byfile"), binary.LittleEndian)
	require.NoError(t, err)
	self := []int32{1001}
	root := []int32{0}

	conns := openbsdConnections(held, all, 0, 0, false)
	for _, want := range []ConnectionStat{
		{Fd: 3, Family: 2, Type: 1, Laddr: Addr{"127.0.0.1", 41001}, Raddr: Addr{"0.0.0.0", 0}, Status: "LISTEN", Uids: self, Pid: 54150},
		{Fd: 4, Family: 2, Type: 1, Laddr: Addr{"127.0.0.1", 26091}, Raddr: Addr{"127.0.0.1", 41001}, Status: "ESTABLISHED", Uids: self, Pid: 54150},
		{Fd: 5, Family: 2, Type: 1, Laddr: Addr{"127.0.0.1", 41001}, Raddr: Addr{"127.0.0.1", 26091}, Status: "ESTABLISHED", Uids: self, Pid: 54150},
		{Fd: 6, Family: 24, Type: 1, Laddr: Addr{"::1", 41002}, Raddr: Addr{"::", 0}, Status: "LISTEN", Uids: self, Pid: 54150},
		{Fd: 7, Family: 2, Type: 2, Laddr: Addr{"127.0.0.1", 41003}, Raddr: Addr{"0.0.0.0", 0}, Status: "NONE", Uids: self, Pid: 54150},
		{Fd: 8, Family: 24, Type: 2, Laddr: Addr{"::1", 41004}, Raddr: Addr{"::", 0}, Status: "NONE", Uids: self, Pid: 54150},
		{Fd: 9, Family: 1, Type: 1, Laddr: Addr{IP: "/tmp/g28b.sock"}, Status: "NONE", Uids: self, Pid: 54150},
		// The descriptor's credentials are sshd's, which created the socket.
		{Fd: 7, Family: 2, Type: 1, Laddr: Addr{"10.128.0.116", 22}, Raddr: Addr{"192.0.2.44", 39852}, Status: "ESTABLISHED", Uids: root, Pid: 50470},
		{Fd: 7, Family: 2, Type: 1, Laddr: Addr{"10.128.0.116", 22}, Raddr: Addr{"192.0.2.44", 39852}, Status: "ESTABLISHED", Uids: root, Pid: 12832},
		{Family: 2, Type: 1, Laddr: Addr{"127.0.0.1", 40001}, Raddr: Addr{"127.0.0.1", 34839}, Status: "TIME_WAIT"},
		{Family: 24, Type: 1, Laddr: Addr{"fe80::1", 25}, Raddr: Addr{"::", 0}, Status: "LISTEN", Uids: root, Pid: 29080, Fd: 9},
	} {
		assert.Contains(t, conns, want)
	}
	// Every socket in kern.file.byfile is either held or reported once with
	// pid 0: the shared ssh socket is not repeated, and the six TIME_WAIT
	// sockets are. (One unix socket in the capture had no holder either.)
	assert.Equal(t, 6, countConns(conns, func(c ConnectionStat) bool { return c.Pid == 0 && c.Family != 1 }))
	assert.Equal(t, 6, countConns(conns, func(c ConnectionStat) bool { return c.Status == "TIME_WAIT" }))
	assert.Equal(t, 2, countConns(conns, func(c ConnectionStat) bool { return c.Laddr == Addr{"10.128.0.116", 22} }))

	mine := openbsdConnections(held, nil, 54150, 0, true)
	assert.Len(t, mine, 7)
	for _, c := range mine {
		assert.Equal(t, int32(54150), c.Pid)
		assert.Nil(t, c.Uids)
	}
	assert.Len(t, openbsdConnections(held, all, 0, 3, false), 3)

	_, err = parseOpenBSDSockets(make([]byte, sizeOfOpenBSDKinfoFile+1), binary.LittleEndian)
	require.Error(t, err)
}
