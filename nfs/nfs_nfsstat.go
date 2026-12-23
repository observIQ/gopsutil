// SPDX-License-Identifier: BSD-3-Clause

package nfs

import (
	"strconv"
	"strings"
)

// parseNfsstat parses `nfsstat` output on AIX.
//
// AIX organizes the output into "Server rpc:", "Server nfs:", "Client rpc:" and
// "Client nfs:" sections. Within each section a row of column NAMES is followed
// by a row of VALUES on the next line; a set of counters may span several such
// name/value line pairs. RPC sections are further split into "Connection
// oriented" (TCP) and "Connectionless" (UDP) transports, whose counters are
// summed. NFS sections report per-operation counts under "Version 2", "Version
// 3" and, with -4, "Version 4", where an operation-name row is followed by a row
// of "<count> <pct>%" tokens.
//
// Parsing therefore remembers the most recent names row and applies the next
// values row to it, keyed by column name rather than by position so that
// multi-line counter groups and reordering are handled correctly.
func parseNfsstat(output string, stats *StatsStat) {
	var (
		section      string
		transport    StatField // which transport's calls the RPC section counts
		nfsVersion   string
		pendingNames []string
	)

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			pendingNames = nil
			continue
		}

		switch {
		case strings.Contains(line, "Server rpc:"):
			section, nfsVersion, pendingNames = "server_rpc", "", nil
			continue
		case strings.Contains(line, "Server nfs:"):
			section, nfsVersion, pendingNames = "server_nfs", "", nil
			continue
		case strings.Contains(line, "Client rpc:"):
			section, nfsVersion, pendingNames = "client_rpc", "", nil
			continue
		case strings.Contains(line, "Client nfs:"):
			section, nfsVersion, pendingNames = "client_nfs", "", nil
			continue
		case strings.Contains(line, "Connection oriented"):
			transport, pendingNames = StatFieldTCPCalls, nil
			continue
		case strings.Contains(line, "Connectionless"):
			transport, pendingNames = StatFieldUDPCalls, nil
			continue
		case strings.HasPrefix(line, "Version 2"):
			nfsVersion, pendingNames = "v2", nil
			continue
		case strings.HasPrefix(line, "Version 3"):
			nfsVersion, pendingNames = "v3", nil
			continue
		case strings.HasPrefix(line, "Version 4"):
			// The server has two of these: its calls and their operations.
			nfsVersion, pendingNames = "v4", nil
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		// A names row starts with a non-numeric token; a values row is numeric.
		if !isNumericField(fields[0]) {
			pendingNames = fields
			continue
		}
		if pendingNames == nil {
			continue
		}

		if strings.Contains(line, "%") {
			applyOperationCounts(section, nfsVersion, pendingNames, fields, stats)
		} else {
			applyNamedValues(section, transport, pendingNames, fields, stats)
		}
		pendingNames = nil
	}
}

// applyNamedValues maps a names row to its values row (1:1 by index) and
// accumulates the values into the appropriate counter struct by column name.
func applyNamedValues(section string, transport StatField, names, values []string, stats *StatsStat) {
	var c counters
	switch section {
	case "server_rpc":
		c = &stats.RPCServerStats
	case "client_rpc":
		c = &stats.RPCClientStats
	case "server_nfs":
		c = &stats.NFSServerStats
	case "client_nfs":
		c = &stats.NFSClientStats
	default:
		return
	}
	for i, name := range names {
		if i >= len(values) {
			break
		}
		v := parseUint64(values[i])
		reportNative(c, name, v)
		if name == "calls" && strings.HasSuffix(section, "_rpc") {
			report(c, transport, v)
		}
	}
}

// aixV4Names are the NFSv4 operations nfsstat shortens to fit its columns.
var aixV4Names = map[string]string{
	"del-purge":  "delegpurge",
	"del-ret":    "delegreturn",
	"confirm":    "open_confirm",
	"downgrade":  "open_downgrade",
	"setclid":    "setclientid",
	"clid_cfm":   "setclientid_confirm",
	"release_lo": "release_lockowner",
	"finfo":      "fsinfo",
}

// applyOperationCounts maps an operation-name row to the following counts row.
// The counts row is a sequence of "<count> <pct>%" tokens, so the count for
// operation i is at token index 2*i. Keys are prefixed with the NFS version.
func applyOperationCounts(section, nfsVersion string, names, fields []string, stats *StatsStat) {
	var ops map[string]uint64
	switch section {
	case "server_nfs":
		ops = stats.NFSServerStats.Operations
	case "client_nfs":
		ops = stats.NFSClientStats.Operations
	default:
		return
	}

	for i, name := range names {
		countIdx := i * 2
		if countIdx >= len(fields) {
			break
		}
		if full, ok := aixV4Names[name]; ok && nfsVersion == "v4" {
			name = full
		}
		key := name
		if nfsVersion != "" {
			key = nfsVersion + "_" + name
		}
		ops[key] = parseUint64(fields[countIdx])
	}
}

// isNumericField reports whether a token is a numeric value (optionally with a
// trailing percent sign), distinguishing values rows from names rows.
func isNumericField(s string) bool {
	_, err := strconv.ParseUint(strings.TrimSuffix(s, "%"), 10, 64)
	return err == nil
}

// parseUint64 parses a string to uint64, returning 0 on error.
func parseUint64(s string) uint64 {
	val, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimSuffix(s, "%")), 10, 64)
	return val
}
