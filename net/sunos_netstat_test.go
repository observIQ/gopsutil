// SPDX-License-Identifier: BSD-3-Clause
package net

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sunosNetstatTCP4 = `
TCP: IPv4
   Local Address        Remote Address    Swind  Send-Q Rwind  Recv-Q    State   
-------------------- -------------------- ------ ------ ------ ------ -----------
127.0.0.1.5999             *.*                 0      0 128000      0 LISTEN
      *.*                  *.*                 0      0 128000      0 IDLE
10.128.0.45.22       10.128.0.42.51234    64128      0 128872      0 ESTABLISHED
10.128.0.45.34993    169.254.169.254.80    65535      0  65320      0 TIME_WAIT
10.128.0.45.40000    10.0.0.9.443          65535      0  65320      0 SYN_RCVD
`

const sunosNetstatTCP6 = `
TCP: IPv6
   Local Address                     Remote Address                 Swind  Send-Q Rwind  Recv-Q    State      If 
--------------------------------- --------------------------------- ------ ------ ------ ------ ----------- -----
::1.5999                                *.*                              0      0 128000      0 LISTEN      
      *.56224                           *.*                              0      0 128000      0 BOUND      
`

func TestParseSunOSNetstatTCP(t *testing.T) {
	c4, err := parseSunOSNetstat(sunosNetstatTCP4, sunosAFInet, sunosSockStream)
	require.NoError(t, err)
	require.Len(t, c4, 5)
	assert.Equal(t, "LISTEN", c4[0].Status)
	assert.Equal(t, Addr{IP: "127.0.0.1", Port: 5999}, c4[0].Laddr)
	assert.Equal(t, "CLOSED", c4[1].Status, "IDLE is an unconnected socket")
	assert.Equal(t, "ESTABLISHED", c4[2].Status)
	assert.Equal(t, Addr{IP: "10.128.0.42", Port: 51234}, c4[2].Raddr)
	assert.Equal(t, uint32(2), c4[2].Family)
	assert.Equal(t, uint32(1), c4[2].Type)
	assert.Equal(t, "TIME_WAIT", c4[3].Status)
	assert.Equal(t, "SYN_RECEIVED", c4[4].Status)

	c6, err := parseSunOSNetstat(sunosNetstatTCP6, sunosAFInet6, sunosSockStream)
	require.NoError(t, err)
	require.Len(t, c6, 2)
	assert.Equal(t, Addr{IP: "::1", Port: 5999}, c6[0].Laddr)
	assert.Equal(t, "CLOSED", c6[1].Status)
	assert.Equal(t, uint32(23), c6[1].Family)
}

const sunosNetstatUDP4 = `
UDP: IPv4
   Local Address        Remote Address      State   
-------------------- -------------------- ----------
      *.*                                 Unbound
      *.68                                Idle
10.0.0.1.53          10.0.0.2.5353        Connected
`

func TestParseSunOSNetstatUDP(t *testing.T) {
	c, err := parseSunOSNetstat(sunosNetstatUDP4, sunosAFInet, sunosSockDgram)
	require.NoError(t, err)
	require.Len(t, c, 3)
	assert.Equal(t, Addr{IP: "*", Port: 68}, c[1].Laddr)
	assert.Equal(t, Addr{IP: "10.0.0.2", Port: 5353}, c[2].Raddr)
	assert.Equal(t, uint32(2), c[2].Type)
	assert.Empty(t, c[2].Status)
}
