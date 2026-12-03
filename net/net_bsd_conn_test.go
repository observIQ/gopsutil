// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || openbsd || netbsd || dragonfly

package net

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func findConn(conns []ConnectionStat, match func(ConnectionStat) bool) bool {
	for _, c := range conns {
		if match(c) {
			return true
		}
	}
	return false
}

// Connections reads the kernel's socket tables, so it must work without the
// netstat command and report this process's own sockets with its pid.
func TestConnectionsOfSelf(t *testing.T) {
	t.Setenv("PATH", "")

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	lport := uint32(ln.Addr().(*net.TCPAddr).Port)

	var d net.Dialer
	client, err := d.DialContext(t.Context(), "tcp4", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	server, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })
	cport := uint32(client.LocalAddr().(*net.TCPAddr).Port)

	udp, err := lc.ListenPacket(t.Context(), "udp6", "[::1]:0")
	require.NoError(t, err)
	t.Cleanup(func() { udp.Close() })
	uport := uint32(udp.LocalAddr().(*net.UDPAddr).Port)

	sock := filepath.Join(t.TempDir(), "s")
	ul, err := lc.Listen(t.Context(), "unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { ul.Close() })

	pid := int32(os.Getpid())
	tcp, err := ConnectionsPid("tcp", pid)
	require.NoError(t, err)
	assert.True(t, findConn(tcp, func(c ConnectionStat) bool {
		return c.Status == "LISTEN" && c.Laddr == Addr{"127.0.0.1", lport} && c.Pid == pid
	}), "listener: %v", tcp)
	assert.True(t, findConn(tcp, func(c ConnectionStat) bool {
		return c.Status == "ESTABLISHED" && c.Laddr == Addr{"127.0.0.1", cport} && c.Raddr == Addr{"127.0.0.1", lport}
	}), "client: %v", tcp)
	assert.True(t, findConn(tcp, func(c ConnectionStat) bool {
		return c.Status == "ESTABLISHED" && c.Laddr == Addr{"127.0.0.1", lport} && c.Raddr == Addr{"127.0.0.1", cport}
	}), "server: %v", tcp)
	for _, c := range tcp {
		assert.Equal(t, []int32{int32(os.Getuid())}, c.Uids)
	}

	udp6, err := ConnectionsPid("udp6", pid)
	require.NoError(t, err)
	assert.True(t, findConn(udp6, func(c ConnectionStat) bool {
		return c.Laddr == Addr{"::1", uport} && c.Family == syscall.AF_INET6
	}), "udp6: %v", udp6)

	unix, err := ConnectionsPid("unix", pid)
	require.NoError(t, err)
	assert.True(t, findConn(unix, func(c ConnectionStat) bool { return c.Laddr.IP == sock }), "unix: %v", unix)

	all, err := Connections("all")
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(all), len(tcp)+len(udp6)+len(unix))

	limited, err := ConnectionsMax("tcp", 1)
	require.NoError(t, err)
	assert.Len(t, limited, 1)

	noUids, err := ConnectionsPidWithoutUids("tcp", pid)
	require.NoError(t, err)
	require.NotEmpty(t, noUids)
	for _, c := range noUids {
		assert.Empty(t, c.Uids)
	}

	_, err = Connections("bogus")
	require.Error(t, err)
}
