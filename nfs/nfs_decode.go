// SPDX-License-Identifier: BSD-3-Clause

package nfs

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The code that turns each kernel's raw statistics into the structs of this
// package. It is built everywhere so that it can be tested everywhere.

// field is one counter of a struct.
type field struct {
	name  StatField
	value *uint64
}

// counters is implemented by the structs that hold counters.
type counters interface {
	fields() []field
	reported() *[]StatField
	// empty reports whether nothing was read into the struct.
	empty() bool
}

func (s *RPCClientStat) fields() []field {
	return []field{
		{StatFieldCalls, &s.Calls},
		{StatFieldTCPCalls, &s.TCPCalls},
		{StatFieldUDPCalls, &s.UDPCalls},
		{StatFieldBadCalls, &s.BadCalls},
		{StatFieldBadXIDs, &s.BadXIDs},
		{StatFieldTimeouts, &s.Timeouts},
		{StatFieldNewCreds, &s.NewCreds},
		{StatFieldBadVerfs, &s.BadVerfs},
		{StatFieldTimers, &s.Timers},
		{StatFieldNoMem, &s.NoMem},
		{StatFieldCantConn, &s.CantConn},
		{StatFieldInterrupts, &s.Interrupts},
		{StatFieldRetrans, &s.Retrans},
		{StatFieldCantSend, &s.CantSend},
	}
}

func (s *RPCServerStat) fields() []field {
	return []field{
		{StatFieldCalls, &s.Calls},
		{StatFieldTCPCalls, &s.TCPCalls},
		{StatFieldUDPCalls, &s.UDPCalls},
		{StatFieldBadCalls, &s.BadCalls},
		{StatFieldNullRecv, &s.NullRecv},
		{StatFieldBadLen, &s.BadLen},
		{StatFieldXdrCall, &s.XdrCall},
		{StatFieldDupChecks, &s.DupChecks},
		{StatFieldDupReqs, &s.DupReqs},
	}
}

func (s *NFSClientStat) fields() []field {
	return []field{
		{StatFieldCalls, &s.Calls},
		{StatFieldBadCalls, &s.BadCalls},
		{StatFieldClGets, &s.ClGets},
		{StatFieldClTooMany, &s.ClTooMany},
	}
}

func (s *NFSServerStat) fields() []field {
	return []field{
		{StatFieldCalls, &s.Calls},
		{StatFieldBadCalls, &s.BadCalls},
		{StatFieldPublicV2, &s.PublicV2},
		{StatFieldPublicV3, &s.PublicV3},
		{StatFieldReadBytes, &s.ReadBytes},
		{StatFieldWriteBytes, &s.WriteBytes},
		{StatFieldThreads, &s.Threads},
	}
}

func (s *RPCClientStat) reported() *[]StatField { return &s.Reported }
func (s *RPCServerStat) reported() *[]StatField { return &s.Reported }
func (s *NFSClientStat) reported() *[]StatField { return &s.Reported }
func (s *NFSServerStat) reported() *[]StatField { return &s.Reported }

func (s *RPCClientStat) empty() bool { return len(s.Reported) == 0 }
func (s *RPCServerStat) empty() bool { return len(s.Reported) == 0 }
func (s *NFSClientStat) empty() bool { return len(s.Reported) == 0 && len(s.Operations) == 0 }
func (s *NFSServerStat) empty() bool { return len(s.Reported) == 0 && len(s.Operations) == 0 }

func newStats() *StatsStat {
	return &StatsStat{
		NFSClientStats: NFSClientStat{Operations: make(map[string]uint64)},
		NFSServerStats: NFSServerStat{Operations: make(map[string]uint64)},
	}
}

// available returns c, or ErrNotAvailable if nothing was read into it.
func available[T counters](c T) (T, error) {
	if c.empty() {
		var none T
		return none, ErrNotAvailable
	}
	return c, nil
}

// availableStats returns s, or ErrNotAvailable if nothing was read into any of
// its parts.
func availableStats(s *StatsStat) (*StatsStat, error) {
	if s.RPCClientStats.empty() && s.RPCServerStats.empty() && s.NFSClientStats.empty() && s.NFSServerStats.empty() {
		return nil, ErrNotAvailable
	}
	return s, nil
}

// report adds v to field f of c and lists the field as reported.
func report(c counters, f StatField, v uint64) {
	for _, field := range c.fields() {
		if field.name != f {
			continue
		}
		*field.value += v
		if r := c.reported(); !slices.Contains(*r, f) {
			*r = append(*r, f)
		}
		return
	}
}

// reportNative is report for a counter by its name in nfsstat or kstat, such as
// badcalls or public_v2. A name without a field is ignored.
func reportNative(c counters, name string, v uint64) {
	name = strings.ReplaceAll(name, "_", "")
	for _, field := range c.fields() {
		if strings.EqualFold(string(field.name), name) {
			report(c, field.name, v)
			return
		}
	}
}

// procedures are the NFSv3 procedures in protocol order. The BSD kernels count
// the NFSv2 ones in the same slots.
var procedures = []string{
	"null", "getattr", "setattr", "lookup", "access", "readlink", "read", "write",
	"create", "mkdir", "symlink", "mknod", "remove", "rmdir", "rename", "link",
	"readdir", "readdirplus", "fsstat", "fsinfo", "pathconf", "commit",
}

// bsdLayout is the shape of struct nfsstats on OpenBSD, NetBSD and DragonFly.
// They share an ancestor: an array of counters of one size, in the same order,
// starting with 16 cache counters. Only the number of procedures differs.
type bsdLayout struct {
	wordSize   int
	procedures int
}

var (
	openbsdLayout = bsdLayout{wordSize: 8, procedures: 23}
	// The last procedures here are leftovers of an old NFS variant.
	netbsdLayout = bsdLayout{wordSize: 4, procedures: 26}
)

func decodeOpenBSD(buf []byte, order binary.ByteOrder) (*StatsStat, error) {
	return openbsdLayout.decode(buf, order)
}

func decodeNetBSD(buf []byte, order binary.ByteOrder) (*StatsStat, error) {
	return netbsdLayout.decode(buf, order)
}

// decodeDragonFly decodes DragonFly's struct, which is NetBSD's with other
// counters at the end that are not used here.
func decodeDragonFly(buf []byte, order binary.ByteOrder) (*StatsStat, error) {
	return netbsdLayout.decode(buf, order)
}

func (l bsdLayout) decode(buf []byte, order binary.ByteOrder) (*StatsStat, error) {
	// Counter positions.
	var (
		client      = 16
		retries     = client + l.procedures
		server      = retries + 1
		requests    = server + l.procedures + 2 // after two error counters
		timeouts    = requests + 1
		unexpected  = requests + 2
		invalid     = requests + 3
		inProgress  = requests + 4
		idempotent  = requests + 5
		otherHits   = requests + 6
		misses      = requests + 7
		minimumSize = (misses + 1) * l.wordSize
	)
	if len(buf) < minimumSize {
		return nil, shortError(len(buf), minimumSize)
	}
	counter := func(i int) uint64 {
		if l.wordSize == 4 {
			return uint64(order.Uint32(buf[i*4:]))
		}
		return order.Uint64(buf[i*8:])
	}
	// total adds counters up. With 32-bit counters the total wraps at 2^32 as
	// well, so that it still looks like one counter when one of them wraps.
	total := func(v ...uint64) uint64 {
		var n uint64
		for _, c := range v {
			n += c
		}
		if l.wordSize == 4 {
			n = uint64(uint32(n))
		}
		return n
	}

	s := newStats()
	var clientCalls, serverCalls uint64
	for i, name := range procedures {
		s.NFSClientStats.Operations[name] = counter(client + i)
		s.NFSServerStats.Operations[name] = counter(server + i)
		clientCalls = total(clientCalls, counter(client+i))
		serverCalls = total(serverCalls, counter(server+i))
	}
	report(&s.NFSClientStats, StatFieldCalls, clientCalls)
	report(&s.NFSServerStats, StatFieldCalls, serverCalls)

	report(&s.RPCClientStats, StatFieldCalls, counter(requests))
	report(&s.RPCClientStats, StatFieldBadCalls, counter(invalid))
	report(&s.RPCClientStats, StatFieldBadXIDs, counter(unexpected))
	report(&s.RPCClientStats, StatFieldTimeouts, counter(timeouts))
	report(&s.RPCClientStats, StatFieldRetrans, counter(retries))

	hits := total(counter(inProgress), counter(idempotent), counter(otherHits))
	report(&s.RPCServerStats, StatFieldDupChecks, total(hits, counter(misses)))
	report(&s.RPCServerStats, StatFieldDupReqs, hits)
	return s, nil
}

// freebsdClientV4 are the client procedures FreeBSD counts after the NFSv3
// ones. Some are compounds of its own that join several operations.
var freebsdClientV4 = []string{
	"lookupp", "setclientid", "setclientid_confirm", "lock", "locku", "open", "close",
	"open_confirm", "lockt", "open_downgrade", "renew", "putrootfh", "release_lockowner",
	"delegreturn", "retdelegremove", "retdelegrename1", "retdelegrename2", "getacl", "setacl",
	"exchange_id", "create_session", "destroy_session", "destroy_clientid", "free_stateid",
	"layoutget", "getdeviceinfo", "layoutcommit", "layoutreturn", "reclaim_complete", "writeds",
	"readds", "commitds", "openlayget", "createlayget", "io_advise", "allocate", "copy", "seek",
	"seekds", "getextattr", "setextattr", "rmextattr", "listextattr", "bind_conn_to_session",
	"lookupopen", "deallocate", "layouterror", "appendwrite", "openattr", "clone",
}

// freebsdServer names the slots of FreeBSD's server counters. They follow the
// NFSv4 operation numbers, and NFSv2 and v3 calls count in the matching slot,
// so those have no version prefix. Slots 1 and 2 are unused.
var freebsdServer = []string{
	"null", "", "", "access", "v4_close", "commit", "v4_create", "v4_delegpurge",
	"v4_delegreturn", "getattr", "v4_getfh", "link", "v4_lock", "v4_lockt", "v4_locku",
	"lookup", "v4_lookupp", "v4_nverify", "v4_open", "v4_openattr", "v4_open_confirm",
	"v4_open_downgrade", "v4_putfh", "v4_putpubfh", "v4_putrootfh", "read", "readdir",
	"readlink", "remove", "rename", "v4_renew", "v4_restorefh", "v4_savefh", "v4_secinfo",
	"setattr", "v4_setclientid", "v4_setclientid_confirm", "v4_verify", "write",
	"v4_release_lockowner", "v4_backchannel_ctl", "v4_bind_conn_to_session", "v4_exchange_id",
	"v4_create_session", "v4_destroy_session", "v4_free_stateid", "v4_get_dir_delegation",
	"v4_getdeviceinfo", "v4_getdevicelist", "v4_layoutcommit", "v4_layoutget",
	"v4_layoutreturn", "v4_secinfo_no_name", "v4_sequence", "v4_set_ssv", "v4_test_stateid",
	"v4_want_delegation", "v4_destroy_clientid", "v4_reclaim_complete", "v4_allocate",
	"v4_copy", "v4_copy_notify", "v4_deallocate", "v4_io_advise", "v4_layouterror",
	"v4_layoutstats", "v4_offload_cancel", "v4_offload_status", "v4_read_plus", "v4_seek",
	"v4_write_same", "v4_clone", "v4_getxattr", "v4_setxattr", "v4_listxattrs",
	"v4_removexattr",
	// NFSv2 and v3 only.
	"symlink", "mkdir", "rmdir", "readdirplus", "mknod", "fsstat", "fsinfo", "pathconf", "create",
}

// Positions in struct nfsstatsv1, counted in 64-bit counters. The struct starts
// with an int, and has another one between freebsdLastBeforeInt and the rest.
const (
	freebsdClient     = 18
	freebsdServerOps  = 99
	freebsdRequests   = 201
	freebsdTimeouts   = 202
	freebsdInvalid    = 204
	freebsdInProgress = 205
	freebsdOtherHits  = 207
	freebsdMisses     = 208
	// Counters before the second int.
	freebsdFirstPart = 210
	freebsdBytes     = 253
	freebsdBytesLen  = 100
	freebsdReadSlot  = 25
	freebsdWriteSlot = 38
)

// decodeFreeBSD decodes struct nfsstatsv1. align is the alignment of a 64-bit
// integer in it, which is 4 on 386 and 8 elsewhere.
func decodeFreeBSD(buf []byte, order binary.ByteOrder, align int) (*StatsStat, error) {
	offset := func(i int) int {
		o := align + i*8
		if i >= freebsdFirstPart {
			o += align
		}
		return o
	}
	if minimum := offset(freebsdBytes + freebsdBytesLen); len(buf) < minimum {
		return nil, shortError(len(buf), minimum)
	}
	counter := func(i int) uint64 { return order.Uint64(buf[offset(i):]) }

	s := newStats()
	var calls uint64
	for i, name := range procedures {
		s.NFSClientStats.Operations[name] = counter(freebsdClient + i)
		calls += counter(freebsdClient + i)
	}
	for i, name := range freebsdClientV4 {
		n := counter(freebsdClient + len(procedures) + i)
		s.NFSClientStats.Operations["v4_"+name] = n
		calls += n
	}
	report(&s.NFSClientStats, StatFieldCalls, calls)

	for i, name := range freebsdServer {
		if name != "" {
			s.NFSServerStats.Operations[name] = counter(freebsdServerOps + i)
		}
	}
	report(&s.NFSServerStats, StatFieldReadBytes, counter(freebsdBytes+freebsdReadSlot))
	report(&s.NFSServerStats, StatFieldWriteBytes, counter(freebsdBytes+freebsdWriteSlot))

	// The struct also has retry and unexpected reply counters, but the kernel
	// never increments them.
	report(&s.RPCClientStats, StatFieldCalls, counter(freebsdRequests))
	report(&s.RPCClientStats, StatFieldBadCalls, counter(freebsdInvalid))
	report(&s.RPCClientStats, StatFieldTimeouts, counter(freebsdTimeouts))

	hits := counter(freebsdInProgress) + counter(freebsdOtherHits)
	report(&s.RPCServerStats, StatFieldDupChecks, hits+counter(freebsdMisses))
	report(&s.RPCServerStats, StatFieldDupReqs, hits)
	return s, nil
}

func shortError(got, want int) error {
	return fmt.Errorf("NFS statistics are %d bytes long, expected at least %d", got, want)
}

// kstatPatterns select the kstats parseKstat reads. COTS is TCP and CLTS is
// UDP.
var kstatPatterns = []string{
	"nfs::/^rfs(proc|req)cnt_v(2|3|4|41)$|^nfs(4|41)?_client$|^nfs_server$/:",
	"unix:0:/^rpc_(clts|cots|rdma)_(client|server)$/:",
}

// parseKstat parses `kstat -p` output of Solaris and illumos, whose lines are
// module:instance:name:statistic, a tab and the value.
func parseKstat(out string) *StatsStat {
	s := newStats()
	for line := range strings.Lines(out) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok {
			continue
		}
		parts := strings.Split(key, ":")
		if len(parts) != 4 {
			continue
		}
		name, stat := parts[2], parts[3]
		if stat == "class" || stat == "crtime" || stat == "snaptime" {
			continue
		}
		v, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			continue
		}

		if version, ok := strings.CutPrefix(name, "rfsreqcnt_"); ok {
			s.NFSClientStats.Operations[version+"_"+stat] = v
			continue
		}
		if version, ok := strings.CutPrefix(name, "rfsproccnt_"); ok {
			s.NFSServerStats.Operations[version+"_"+stat] = v
			continue
		}

		var c counters
		switch name {
		case "nfs_client", "nfs4_client", "nfs41_client":
			c = &s.NFSClientStats
		case "nfs_server":
			// The instance is the RPC program version. Solaris 11.4 also has
			// an instance 0, which is not one of them.
			if parts[1] == "0" {
				continue
			}
			c = &s.NFSServerStats
		case "rpc_clts_client", "rpc_cots_client", "rpc_rdma_client":
			c = &s.RPCClientStats
		case "rpc_clts_server", "rpc_cots_server", "rpc_rdma_server":
			c = &s.RPCServerStats
		default:
			continue
		}
		reportNative(c, stat, v)
		if stat == "calls" {
			switch {
			case strings.HasPrefix(name, "rpc_cots_"):
				report(c, StatFieldTCPCalls, v)
			case strings.HasPrefix(name, "rpc_clts_"):
				report(c, StatFieldUDPCalls, v)
			}
		}
	}
	return s
}
