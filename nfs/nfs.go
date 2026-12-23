// SPDX-License-Identifier: BSD-3-Clause
package nfs

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/shirou/gopsutil/v4/internal/common"
)

var invoke common.Invoker = common.Invoke{}

// ErrNotAvailable is returned on a supported platform when the kernel has no
// NFS counters, because NFS is not loaded or because this process cannot read
// them.
var ErrNotAvailable = errors.New("NFS statistics are not available")

// StatField names a counter of one of the structs below. Its value is the JSON
// name of that field.
type StatField string

const (
	StatFieldCalls      StatField = "calls"
	StatFieldTCPCalls   StatField = "tcpCalls"
	StatFieldUDPCalls   StatField = "udpCalls"
	StatFieldBadCalls   StatField = "badCalls"
	StatFieldBadXIDs    StatField = "badXids"
	StatFieldTimeouts   StatField = "timeouts"
	StatFieldNewCreds   StatField = "newCreds"
	StatFieldBadVerfs   StatField = "badVerfs"
	StatFieldTimers     StatField = "timers"
	StatFieldNoMem      StatField = "noMem"
	StatFieldCantConn   StatField = "cantConn"
	StatFieldInterrupts StatField = "interrupts"
	StatFieldRetrans    StatField = "retrans"
	StatFieldCantSend   StatField = "cantSend"
	StatFieldNullRecv   StatField = "nullRecv"
	StatFieldBadLen     StatField = "badLen"
	StatFieldXdrCall    StatField = "xdrCall"
	StatFieldDupChecks  StatField = "dupChecks"
	StatFieldDupReqs    StatField = "dupReqs"
	StatFieldClGets     StatField = "clGets"
	StatFieldClTooMany  StatField = "clTooMany"
	StatFieldPublicV2   StatField = "publicV2"
	StatFieldPublicV3   StatField = "publicV3"
	StatFieldReadBytes  StatField = "readBytes"
	StatFieldWriteBytes StatField = "writeBytes"
	StatFieldThreads    StatField = "threads"
)

// Each platform keeps only some of these counters. One it does not keep stays
// at zero, which is also a normal count. To tell the two apart, Reported lists
// the fields that were read, and Has tests for one. An operation was read if
// its name is in Operations.
//
// NetBSD and DragonFly keep 32-bit counters, which start again at zero after
// 2^32. Totals of those counters do the same.

// RPCClientStat represents RPC client statistics
type RPCClientStat struct {
	Calls uint64 `json:"calls"`
	// TCPCalls and UDPCalls are the calls made over each transport.
	TCPCalls   uint64 `json:"tcpCalls"`
	UDPCalls   uint64 `json:"udpCalls"`
	BadCalls   uint64 `json:"badCalls"`
	BadXIDs    uint64 `json:"badXids"`
	Timeouts   uint64 `json:"timeouts"`
	NewCreds   uint64 `json:"newCreds"`
	BadVerfs   uint64 `json:"badVerfs"`
	Timers     uint64 `json:"timers"`
	NoMem      uint64 `json:"noMem"`
	CantConn   uint64 `json:"cantConn"`
	Interrupts uint64 `json:"interrupts"`
	Retrans    uint64 `json:"retrans"`
	CantSend   uint64 `json:"cantSend"`

	Reported []StatField `json:"reported"`
}

// RPCServerStat represents RPC server statistics
type RPCServerStat struct {
	Calls uint64 `json:"calls"`
	// TCPCalls and UDPCalls are the calls received over each transport.
	TCPCalls uint64 `json:"tcpCalls"`
	UDPCalls uint64 `json:"udpCalls"`
	BadCalls uint64 `json:"badCalls"`
	NullRecv uint64 `json:"nullRecv"`
	BadLen   uint64 `json:"badLen"`
	XdrCall  uint64 `json:"xdrCall"`
	// DupChecks counts the calls looked up in the duplicate request cache,
	// and DupReqs the ones found there.
	DupChecks uint64 `json:"dupChecks"`
	DupReqs   uint64 `json:"dupReqs"`

	Reported []StatField `json:"reported"`
}

// NFSClientStat represents NFS client statistics
type NFSClientStat struct {
	Calls     uint64 `json:"calls"`
	BadCalls  uint64 `json:"badCalls"`
	ClGets    uint64 `json:"clGets"`
	ClTooMany uint64 `json:"clTooMany"`
	// Operations counts calls per operation. A name starts with v2_, v3_ or
	// v4_ where the kernel counts that version by itself, and Oracle Solaris
	// 11.4 has v41_ for NFSv4.1. The BSDs count the versions together, so
	// there a shared operation has its plain name, such as getattr, and only
	// operations new in NFSv4 have a prefix.
	Operations map[string]uint64 `json:"operations"`

	Reported []StatField `json:"reported"`
}

// NFSServerStat represents NFS server statistics
type NFSServerStat struct {
	Calls    uint64 `json:"calls"`
	BadCalls uint64 `json:"badCalls"`
	PublicV2 uint64 `json:"publicV2"`
	PublicV3 uint64 `json:"publicV3"`
	// ReadBytes and WriteBytes are the data clients read and wrote.
	ReadBytes  uint64 `json:"readBytes"`
	WriteBytes uint64 `json:"writeBytes"`
	// Threads is the current number of server threads.
	Threads uint64 `json:"threads"`
	// Operations counts operations, named as in NFSClientStat. An NFSv4 call
	// is one v4_compound that holds several of the other v4_ operations, so
	// the operations can add up to more than Calls.
	Operations map[string]uint64 `json:"operations"`

	Reported []StatField `json:"reported"`
}

// StatsStat represents complete NFS statistics
type StatsStat struct {
	RPCClientStats RPCClientStat `json:"rpcClient"`
	RPCServerStats RPCServerStat `json:"rpcServer"`
	NFSClientStats NFSClientStat `json:"nfsClient"`
	NFSServerStats NFSServerStat `json:"nfsServer"`
}

func (s StatsStat) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (s RPCClientStat) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (s RPCServerStat) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (s NFSClientStat) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (s NFSServerStat) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Has reports whether the platform reported field f.
func (s RPCClientStat) Has(f StatField) bool { return slices.Contains(s.Reported, f) }

// Has reports whether the platform reported field f.
func (s RPCServerStat) Has(f StatField) bool { return slices.Contains(s.Reported, f) }

// Has reports whether the platform reported field f.
func (s NFSClientStat) Has(f StatField) bool { return slices.Contains(s.Reported, f) }

// Has reports whether the platform reported field f.
func (s NFSServerStat) Has(f StatField) bool { return slices.Contains(s.Reported, f) }

// Stats returns all NFS and RPC statistics.
func Stats() (*StatsStat, error) {
	return StatsWithContext(context.Background())
}

// StatsWithContext returns all NFS and RPC statistics.
func StatsWithContext(ctx context.Context) (*StatsStat, error) {
	return statsWithContext(ctx)
}

// RPCClientStats returns RPC client statistics
func RPCClientStats() (*RPCClientStat, error) {
	return RPCClientStatsWithContext(context.Background())
}

// RPCClientStatsWithContext returns RPC client statistics
func RPCClientStatsWithContext(ctx context.Context) (*RPCClientStat, error) {
	stats, err := statsWithContext(ctx)
	if err != nil {
		return nil, err
	}
	return available(&stats.RPCClientStats)
}

// RPCServerStats returns RPC server statistics
func RPCServerStats() (*RPCServerStat, error) {
	return RPCServerStatsWithContext(context.Background())
}

// RPCServerStatsWithContext returns RPC server statistics
func RPCServerStatsWithContext(ctx context.Context) (*RPCServerStat, error) {
	stats, err := statsWithContext(ctx)
	if err != nil {
		return nil, err
	}
	return available(&stats.RPCServerStats)
}

// ClientStats returns NFS client statistics
func ClientStats() (*NFSClientStat, error) {
	return ClientStatsWithContext(context.Background())
}

// ClientStatsWithContext returns NFS client statistics
func ClientStatsWithContext(ctx context.Context) (*NFSClientStat, error) {
	stats, err := statsWithContext(ctx)
	if err != nil {
		return nil, err
	}
	return available(&stats.NFSClientStats)
}

// ServerStats returns NFS server statistics
func ServerStats() (*NFSServerStat, error) {
	return ServerStatsWithContext(context.Background())
}

// ServerStatsWithContext returns NFS server statistics
func ServerStatsWithContext(ctx context.Context) (*NFSServerStat, error) {
	stats, err := statsWithContext(ctx)
	if err != nil {
		return nil, err
	}
	return available(&stats.NFSServerStats)
}
