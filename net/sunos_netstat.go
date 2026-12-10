// SPDX-License-Identifier: BSD-3-Clause
package net

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// sunosRunner runs a command and returns its output, as common.Invoke does. Tests replace
// it with a fake.
type sunosRunner func(ctx context.Context, name string, arg ...string) ([]byte, error)

// sunosConnKind is one netstat(8) read: the -f address family and -P protocol, and the
// Family and Type its connections report.
type sunosConnKind struct {
	af, proto string
	family    uint32
	sockType  uint32
}

// sunosConnections reads connections with netstat(8), which does not report the owning
// process, so only pid 0 (every connection) is supported.
func sunosConnections(ctx context.Context, run sunosRunner, table map[string][]sunosConnKind, kind string, pid int32, maxConn int) ([]ConnectionStat, error) {
	if pid != 0 {
		return []ConnectionStat{}, common.ErrNotImplementedError
	}
	if kind == "" {
		kind = "all"
	}
	kinds, ok := table[kind]
	if !ok {
		return nil, fmt.Errorf("invalid kind, %s", kind)
	}
	ret := []ConnectionStat{}
	for _, k := range kinds {
		out, err := run(ctx, "netstat", "-an", "-f", k.af, "-P", k.proto)
		if err != nil {
			return nil, fmt.Errorf("could not execute netstat: %w", err)
		}
		ret = append(ret, parseSunOSNetstat(string(out), k)...)
	}
	if maxConn > 0 && len(ret) > maxConn {
		ret = ret[:maxConn]
	}
	return ret, nil
}

// sunosTCPStates maps netstat(8) TCP state names to the names Linux and the BSDs report.
// IDLE and BOUND are illumos states for sockets that are neither listening nor connected,
// which those systems show as CLOSE.
var sunosTCPStates = map[string]string{
	"CLOSED":      "CLOSE",
	"IDLE":        "CLOSE",
	"BOUND":       "CLOSE",
	"LISTEN":      "LISTEN",
	"SYN_SENT":    "SYN_SENT",
	"SYN_RCVD":    "SYN_RECV",
	"ESTABLISHED": "ESTABLISHED",
	"CLOSE_WAIT":  "CLOSE_WAIT",
	"FIN_WAIT_1":  "FIN_WAIT1",
	"CLOSING":     "CLOSING",
	"LAST_ACK":    "LAST_ACK",
	"FIN_WAIT_2":  "FIN_WAIT2",
	"TIME_WAIT":   "TIME_WAIT",
}

// parseSunOSNetstat parses the output of `netstat -an -f <inet|inet6> -P <tcp|udp>` on
// illumos and Solaris. Rows follow a dashed separator line; addresses are written as
// host.port, with "*" for a wildcard host or port.
func parseSunOSNetstat(out string, k sunosConnKind) []ConnectionStat {
	inet6 := k.af == "inet6"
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
		c := ConnectionStat{
			Family: k.family,
			Type:   k.sockType,
			Laddr:  sunosAddr(fields[0], inet6),
			Raddr:  sunosAddr("*.*", inet6),
			Status: "NONE",
		}
		if k.proto == "tcp" {
			// local remote swind send-q rwind recv-q state [if]
			if len(fields) < 7 {
				continue
			}
			c.Raddr = sunosAddr(fields[1], inet6)
			state, ok := sunosTCPStates[fields[6]]
			if !ok {
				state = fields[6]
			}
			c.Status = state
		} else if len(fields) >= 3 && strings.Contains(fields[1], ".") {
			// local remote state [if]: a connected UDP socket has a remote address.
			c.Raddr = sunosAddr(fields[1], inet6)
		}
		ret = append(ret, c)
	}
	return ret
}

// sunosAddr splits host.port. A "*" host is the family's wildcard address (0.0.0.0 or ::),
// and a "*" port is 0.
func sunosAddr(s string, inet6 bool) Addr {
	i := strings.LastIndex(s, ".")
	if i < 0 {
		return Addr{}
	}
	host, port := s[:i], s[i+1:]
	if host == "*" {
		host = "0.0.0.0"
		if inet6 {
			host = "::"
		}
	}
	if port == "*" {
		return Addr{IP: host}
	}
	p, err := strconv.ParseUint(port, 10, 32)
	if err != nil {
		return Addr{IP: host}
	}
	return Addr{IP: host, Port: uint32(p)}
}
