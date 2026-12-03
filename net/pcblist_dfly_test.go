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

// The fixtures come from DragonFly 6.4.2 (amd64) with nc listening on TCP
// 41301 (and connected to it), on UDP 41302 and on the unix socket
// /tmp/g22.sock. The expected values come from netstat -an taken at the same
// moment. The public address of the ssh client is replaced with 192.0.2.44.
func dragonflyFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "dragonfly", "6.4-amd64", name))
	require.NoError(t, err)
	return b
}

func dragonflyFixturePcbs(t *testing.T, name string, proto pcbProto) []bsdPcb {
	t.Helper()
	pcbs, err := parseDragonFlyPcblist(dragonflyFixture(t, name), binary.LittleEndian, proto)
	require.NoError(t, err)
	return pcbs
}

func hasPcb(pcbs []bsdPcb, match func(*bsdPcb) bool) bool {
	for i := range pcbs {
		if match(&pcbs[i]) {
			return true
		}
	}
	return false
}

func TestParseDragonFlyTCPPcblist(t *testing.T) {
	pcbs := dragonflyFixturePcbs(t, "net.inet.tcp.pcblist", pcbTCP)
	assert.Len(t, pcbs, 11)
	assert.Equal(t, map[string]int{"ESTABLISHED": 3, "LISTEN": 4, "TIME_WAIT": 4}, statusCounts(pcbs))
	for _, want := range []bsdPcb{
		{family: freebsdAFInet, laddr: Addr{"127.0.0.1", 41301}, raddr: Addr{"127.0.0.1", 1367}, status: "ESTABLISHED"},
		{family: freebsdAFInet, laddr: Addr{"127.0.0.1", 1367}, raddr: Addr{"127.0.0.1", 41301}, status: "ESTABLISHED"},
		{family: freebsdAFInet, laddr: Addr{"0.0.0.0", 41301}, raddr: Addr{"0.0.0.0", 0}, status: "LISTEN"},
		{family: freebsdAFInet6, laddr: Addr{"::", 22}, raddr: Addr{"::", 0}, status: "LISTEN"},
		{family: freebsdAFInet, laddr: Addr{"10.128.0.113", 22}, raddr: Addr{"192.0.2.44", 42492}, status: "ESTABLISHED"},
		{family: freebsdAFInet, laddr: Addr{"10.128.0.113", 4803}, raddr: Addr{"169.254.169.254", 80}, status: "TIME_WAIT"},
	} {
		assert.True(t, hasPcb(pcbs, func(p *bsdPcb) bool {
			return p.family == want.family && p.laddr == want.laddr && p.raddr == want.raddr &&
				p.status == want.status && p.sockType == freebsdSockStream
		}), "%+v", want)
	}
}

func TestParseDragonFlyUDPPcblist(t *testing.T) {
	pcbs := dragonflyFixturePcbs(t, "net.inet.udp.pcblist", pcbUDP)
	assert.Len(t, pcbs, 5)
	for _, want := range []bsdPcb{
		{family: freebsdAFInet, laddr: Addr{"0.0.0.0", 41302}},
		{family: freebsdAFInet, laddr: Addr{"10.128.0.113", 68}},
		{family: freebsdAFInet6, laddr: Addr{"::", 0}},
	} {
		assert.True(t, hasPcb(pcbs, func(p *bsdPcb) bool {
			return p.family == want.family && p.laddr == want.laddr && p.sockType == freebsdSockDgram && p.status == "NONE"
		}), "%+v", want)
	}
}

func TestParseDragonFlyUnixPcblist(t *testing.T) {
	stream := dragonflyFixturePcbs(t, "net.local.stream.pcblist", pcbUnix)
	assert.Len(t, stream, 11)
	for _, path := range []string{"/tmp/g22.sock", "/var/run/devd.pipe", "/var/run/dhcpcd/vtnet0-4.sock"} {
		assert.True(t, hasPcb(stream, func(p *bsdPcb) bool {
			return p.laddr.IP == path && p.family == freebsdAFUnix && p.sockType == freebsdSockStream
		}), path)
	}
	dgram := dragonflyFixturePcbs(t, "net.local.dgram.pcblist", pcbUnix)
	assert.Len(t, dgram, 17)
	for i := range dgram {
		assert.Equal(t, uint32(freebsdSockDgram), dgram[i].sockType)
	}
}

// Every TCP socket but the four in TIME_WAIT is held by a process.
func TestDragonFlyTCPConnections(t *testing.T) {
	pcbs := dragonflyFixturePcbs(t, "net.inet.tcp.pcblist", pcbTCP)
	files, err := parseDragonFlySocketFiles(dragonflyFixture(t, "kern.file"), binary.LittleEndian)
	require.NoError(t, err)
	conns := bsdConnections(pcbs, files, 0, 0, false)
	require.GreaterOrEqual(t, len(conns), 11)
	for _, c := range conns {
		if c.Status == "TIME_WAIT" {
			assert.Zero(t, c.Pid, "%+v", c)
			continue
		}
		assert.Positive(t, c.Pid, "%+v", c)
	}
	// nc ran as the unprivileged ssh user, and sshd's listener as root.
	var nc []ConnectionStat
	for _, c := range conns {
		if c.Laddr.Port == 41301 || c.Raddr.Port == 41301 {
			nc = append(nc, c)
		}
		if c.Status == "LISTEN" && c.Laddr.Port == 22 {
			assert.Equal(t, []int32{0}, c.Uids, "%+v", c)
		}
	}
	require.Len(t, nc, 3)
	for _, c := range nc {
		require.Len(t, c.Uids, 1, "%+v", c)
		assert.Positive(t, c.Uids[0], "%+v", c)
		assert.Equal(t, nc[0].Uids, c.Uids)
	}
}

func TestParseDragonFlyPcblistMalformed(t *testing.T) {
	buf := dragonflyFixture(t, "net.inet.tcp.pcblist")
	_, err := parseDragonFlyPcblist(buf[:len(buf)-100], binary.LittleEndian, pcbTCP)
	require.Error(t, err, "partial record")
	_, err = parseDragonFlyPcblist(buf, binary.LittleEndian, pcbUDP)
	require.Error(t, err, "record size of another list")
	files := dragonflyFixture(t, "kern.file")
	_, err = parseDragonFlySocketFiles(files[:len(files)-1], binary.LittleEndian)
	require.Error(t, err, "partial kern.file")
}
