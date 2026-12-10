// SPDX-License-Identifier: BSD-3-Clause
package net

import (
	"strconv"
	"strings"
)

// Address families and socket types as gopsutil reports them on illumos and Solaris.
const (
	sunosAFInet     = 2
	sunosAFInet6    = 23
	sunosSockStream = 1
	sunosSockDgram  = 2
)

// sunosTCPStates maps netstat(8) TCP state names to the names the BSD implementations
// report. IDLE and BOUND are illumos states for sockets that are neither listening nor
// connected, which the BSDs show as CLOSED.
var sunosTCPStates = map[string]string{
	"CLOSED":      "CLOSED",
	"IDLE":        "CLOSED",
	"BOUND":       "CLOSED",
	"LISTEN":      "LISTEN",
	"SYN_SENT":    "SYN_SENT",
	"SYN_RCVD":    "SYN_RECEIVED",
	"ESTABLISHED": "ESTABLISHED",
	"CLOSE_WAIT":  "CLOSE_WAIT",
	"FIN_WAIT_1":  "FIN_WAIT_1",
	"CLOSING":     "CLOSING",
	"LAST_ACK":    "LAST_ACK",
	"FIN_WAIT_2":  "FIN_WAIT_2",
	"TIME_WAIT":   "TIME_WAIT",
}

// parseSunOSNetstat parses the output of `netstat -an -f <inet|inet6> -P <tcp|udp>` on
// illumos and Solaris. Rows follow a dashed separator line; addresses are written as
// host.port, with "*" for a wildcard.
func parseSunOSNetstat(out string, family, sockType uint32) ([]ConnectionStat, error) {
	var ret []ConnectionStat
	inRows := false
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "---") {
			inRows = true
			continue
		}
		if trimmed == "" {
			inRows = false
			continue
		}
		if !inRows {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		c := ConnectionStat{Family: family, Type: sockType, Laddr: sunosAddr(fields[0])}
		if sockType == sunosSockStream {
			// local remote swind send-q rwind recv-q state [if]
			if len(fields) < 7 {
				continue
			}
			c.Raddr = sunosAddr(fields[1])
			state, ok := sunosTCPStates[fields[6]]
			if !ok {
				state = fields[6]
			}
			c.Status = state
		} else if len(fields) >= 3 && strings.Contains(fields[1], ".") {
			// local remote state: a connected UDP socket has a remote address.
			c.Raddr = sunosAddr(fields[1])
		}
		ret = append(ret, c)
	}
	return ret, nil
}

// sunosAddr splits host.port. "*.*" and "*.<port>" keep "*" as the host.
func sunosAddr(s string) Addr {
	i := strings.LastIndex(s, ".")
	if i < 0 {
		return Addr{}
	}
	host, port := s[:i], s[i+1:]
	if host == "*" && port == "*" {
		return Addr{}
	}
	p, err := strconv.ParseUint(port, 10, 32)
	if err != nil {
		return Addr{IP: host}
	}
	return Addr{IP: host, Port: uint32(p)}
}
