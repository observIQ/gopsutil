// SPDX-License-Identifier: BSD-3-Clause
package net

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// AF_INET, AF_INET6, SOCK_STREAM and SOCK_DGRAM on illumos and Solaris (sys/socket.h).
var (
	testSunOSTCP4 = sunosConnKind{af: "inet", proto: "tcp", family: 2, sockType: 2}
	testSunOSTCP6 = sunosConnKind{af: "inet6", proto: "tcp", family: 26, sockType: 2}
	testSunOSUDP4 = sunosConnKind{af: "inet", proto: "udp", family: 2, sockType: 1}
	testSunOSUDP6 = sunosConnKind{af: "inet6", proto: "udp", family: 26, sockType: 1}
)

// Captured from OmniOS r151060.
const sunosNetstatTCP4 = `
TCP: IPv4
   Local Address        Remote Address    Swind  Send-Q Rwind  Recv-Q    State   
-------------------- -------------------- ------ ------ ------ ------ -----------
127.0.0.1.5999             *.*                 0      0 128000      0 LISTEN
      *.*                  *.*                 0      0 128000      0 IDLE
10.128.0.45.22       10.128.0.42.51234    64128      0 128872      0 ESTABLISHED
10.128.0.45.34993    169.254.169.254.80    65535      0  65320      0 TIME_WAIT
10.128.0.45.40000    10.0.0.9.443          65535      0  65320      0 SYN_RCVD
10.128.0.45.40001    10.0.0.9.443          65535      0  65320      0 FIN_WAIT_1
10.128.0.45.40002    10.0.0.9.443          65535      0  65320      0 FIN_WAIT_2
10.128.0.45.40003    10.0.0.9.443          65535      0  65320      0 CLOSED
10.128.0.45.40004    10.0.0.9.443          65535      0  65320      0 NEWSTATE
10.128.0.45.40005    10.0.0.9.443          65535
`

const sunosNetstatTCP6 = `
TCP: IPv6
   Local Address                     Remote Address                 Swind  Send-Q Rwind  Recv-Q    State      If 
--------------------------------- --------------------------------- ------ ------ ------ ------ ----------- -----
::1.5999                                *.*                              0      0 128000      0 LISTEN      
      *.56224                           *.*                              0      0 128000      0 BOUND      
`

func TestParseSunOSNetstatTCP(t *testing.T) {
	c4 := parseSunOSNetstat(sunosNetstatTCP4, testSunOSTCP4)
	require.Len(t, c4, 9, "the short last row is skipped")
	assert.Equal(t, "LISTEN", c4[0].Status)
	assert.Equal(t, Addr{IP: "127.0.0.1", Port: 5999}, c4[0].Laddr)
	assert.Equal(t, Addr{IP: "0.0.0.0", Port: 0}, c4[0].Raddr)
	assert.Equal(t, Addr{IP: "0.0.0.0", Port: 0}, c4[1].Laddr)
	assert.Equal(t, "CLOSE", c4[1].Status, "IDLE is an unconnected socket")
	assert.Equal(t, "ESTABLISHED", c4[2].Status)
	assert.Equal(t, Addr{IP: "10.128.0.42", Port: 51234}, c4[2].Raddr)
	assert.Equal(t, uint32(2), c4[2].Family)
	assert.Equal(t, uint32(2), c4[2].Type)
	assert.Equal(t, "TIME_WAIT", c4[3].Status)
	// The state names match Linux and the BSDs.
	assert.Equal(t, "SYN_RECV", c4[4].Status)
	assert.Equal(t, "FIN_WAIT1", c4[5].Status)
	assert.Equal(t, "FIN_WAIT2", c4[6].Status)
	assert.Equal(t, "CLOSE", c4[7].Status)
	assert.Equal(t, "NEWSTATE", c4[8].Status, "an unknown state passes through")

	c6 := parseSunOSNetstat(sunosNetstatTCP6, testSunOSTCP6)
	require.Len(t, c6, 2)
	assert.Equal(t, Addr{IP: "::1", Port: 5999}, c6[0].Laddr)
	assert.Equal(t, Addr{IP: "::", Port: 0}, c6[0].Raddr)
	assert.Equal(t, Addr{IP: "::", Port: 56224}, c6[1].Laddr)
	assert.Equal(t, "CLOSE", c6[1].Status, "BOUND is an unconnected socket")
	assert.Equal(t, uint32(26), c6[1].Family)
}

const sunosNetstatUDP4 = `
UDP: IPv4
   Local Address        Remote Address      State   
-------------------- -------------------- ----------
      *.*                                 Unbound
      *.68                                Idle
10.0.0.1.53          10.0.0.2.5353        Connected
`

const sunosNetstatUDP6 = `
UDP: IPv6
   Local Address                     Remote Address                   State      If 
--------------------------------- --------------------------------- ---------- -----
      *.546                                                         Idle       
fe80::1%net0.546                                                    Idle       net0
`

func TestParseSunOSNetstatUDP(t *testing.T) {
	c := parseSunOSNetstat(sunosNetstatUDP4, testSunOSUDP4)
	require.Len(t, c, 3)
	assert.Equal(t, Addr{IP: "0.0.0.0", Port: 0}, c[0].Laddr)
	assert.Equal(t, Addr{IP: "0.0.0.0", Port: 68}, c[1].Laddr)
	assert.Equal(t, Addr{IP: "0.0.0.0", Port: 0}, c[1].Raddr, "an unconnected socket has a wildcard remote")
	assert.Equal(t, Addr{IP: "10.0.0.2", Port: 5353}, c[2].Raddr)
	assert.Equal(t, uint32(1), c[2].Type)
	assert.Equal(t, "NONE", c[2].Status, "UDP has no state, as on Linux and the BSDs")

	c6 := parseSunOSNetstat(sunosNetstatUDP6, testSunOSUDP6)
	require.Len(t, c6, 2)
	assert.Equal(t, Addr{IP: "::", Port: 546}, c6[0].Laddr)
	assert.Equal(t, Addr{IP: "::", Port: 0}, c6[0].Raddr)
	assert.Equal(t, Addr{IP: "fe80::1%net0", Port: 546}, c6[1].Laddr)
	assert.Equal(t, uint32(26), c6[1].Family)
}

func TestSunOSAddr(t *testing.T) {
	assert.Equal(t, Addr{}, sunosAddr("nodot", false))
	assert.Equal(t, Addr{IP: "host"}, sunosAddr("host.x", false))
}

var testSunOSTable = map[string][]sunosConnKind{
	"all": {testSunOSTCP4, testSunOSTCP6, testSunOSUDP4, testSunOSUDP6},
	"tcp": {testSunOSTCP4, testSunOSTCP6},
}

// fakeNetstat answers netstat -an -f <af> -P <proto> with canned output.
func fakeNetstat(outs map[string]string, fail string) sunosRunner {
	return func(_ context.Context, name string, arg ...string) ([]byte, error) {
		key := strings.Join(arg, " ")
		if name != "netstat" || key == fail {
			return nil, errors.New("exit status 1")
		}
		return []byte(outs[key]), nil
	}
}

var testNetstatOuts = map[string]string{
	"-an -f inet -P tcp":  sunosNetstatTCP4,
	"-an -f inet6 -P tcp": sunosNetstatTCP6,
	"-an -f inet -P udp":  sunosNetstatUDP4,
	"-an -f inet6 -P udp": sunosNetstatUDP6,
}

func TestSunOSConnections(t *testing.T) {
	ctx := context.Background()
	run := fakeNetstat(testNetstatOuts, "")

	c, err := sunosConnections(ctx, run, testSunOSTable, "tcp", 0, 0)
	require.NoError(t, err)
	assert.Len(t, c, 11)

	all, err := sunosConnections(ctx, run, testSunOSTable, "", 0, 0)
	require.NoError(t, err, `"" means "all"`)
	assert.Len(t, all, 16)

	c, err = sunosConnections(ctx, run, testSunOSTable, "all", 0, 3)
	require.NoError(t, err)
	assert.Len(t, c, 3, "maxConn caps the result")

	_, err = sunosConnections(ctx, run, testSunOSTable, "unix", 0, 0)
	require.EqualError(t, err, "invalid kind, unix")

	c, err = sunosConnections(ctx, run, testSunOSTable, "tcp", 42, 0)
	require.ErrorIs(t, err, common.ErrNotImplementedError, "netstat does not report the owning process")
	assert.Empty(t, c)

	_, err = sunosConnections(ctx, fakeNetstat(testNetstatOuts, "-an -f inet6 -P tcp"), testSunOSTable, "tcp", 0, 0)
	assert.Error(t, err)
}

func TestParseSunOSNetstat_ShortRow(t *testing.T) {
	assert.Empty(t, parseSunOSNetstat("---- ----\nlonely\n", testSunOSUDP4))
}

// Captured from Oracle Solaris 11.4. UDP rows carry buffer and overflow columns after the
// state, and the IPv6 rows an If column before them.
const solarisNetstatUDP4 = `
UDP: IPv4
   Local Address        Remote Address      State      Send Buf     TxOverflows     Recv Buf     RxOverflows
-------------------- -------------------- ---------- ------------ --------------- ------------ ---------------
      *.*                                 Unbound           57344               0        57344               0 
      *.68                                Idle              57344               0        57344               0 
10.0.2.15.68                              Idle              57344               0        57344               0 
10.0.2.15.53         10.0.2.3.53          Connected         57344               0        57344               0 
`

const solarisNetstatUDP6 = `
UDP: IPv6
   Local Address                     Remote Address                   State      If    Send Buf     TxOverflows     Recv Buf     RxOverflows
--------------------------------- --------------------------------- ---------- ----- ------------ --------------- ------------ ---------------
      *.*                                                           Unbound                 57344               0        57344               0 
      *.546                                                         Idle                    57344               0        57344               0 
`

const solarisNetstatTCP4 = `
TCP: IPv4
   Local Address        Remote Address     Swind  Send-Q  Rwind  Recv-Q    State
-------------------- -------------------- ------- ------ ------- ------ -----------
127.0.0.1.5999             *.*                  0      0  256000      0 LISTEN
      *.*                  *.*                  0      0  256000      0 IDLE
10.0.2.15.22         10.0.2.2.41728         65535      0   64240      0 ESTABLISHED
`

func TestParseSolarisNetstat(t *testing.T) {
	u4 := parseSunOSNetstat(solarisNetstatUDP4, testSunOSUDP4)
	require.Len(t, u4, 4)
	assert.Equal(t, Addr{IP: "0.0.0.0", Port: 0}, u4[0].Raddr, "the buffer columns are not a remote address")
	assert.Equal(t, Addr{IP: "0.0.0.0", Port: 68}, u4[1].Laddr)
	assert.Equal(t, Addr{IP: "10.0.2.15", Port: 68}, u4[2].Laddr)
	assert.Equal(t, Addr{IP: "0.0.0.0", Port: 0}, u4[2].Raddr)
	assert.Equal(t, Addr{IP: "10.0.2.3", Port: 53}, u4[3].Raddr)
	assert.Equal(t, "NONE", u4[3].Status)

	u6 := parseSunOSNetstat(solarisNetstatUDP6, testSunOSUDP6)
	require.Len(t, u6, 2)
	assert.Equal(t, Addr{IP: "::", Port: 546}, u6[1].Laddr)
	assert.Equal(t, Addr{IP: "::", Port: 0}, u6[1].Raddr)

	t4 := parseSunOSNetstat(solarisNetstatTCP4, testSunOSTCP4)
	require.Len(t, t4, 3)
	assert.Equal(t, "LISTEN", t4[0].Status)
	assert.Equal(t, "CLOSE", t4[1].Status)
	assert.Equal(t, Addr{IP: "10.0.2.2", Port: 41728}, t4[2].Raddr)
	assert.Equal(t, "ESTABLISHED", t4[2].Status)
}
