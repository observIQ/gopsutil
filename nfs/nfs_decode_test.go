// SPDX-License-Identifier: BSD-3-Clause

package nfs

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The binary fixtures are the statistics structs of amd64 kernels, read after a
// fixed run of NFS traffic. The expected values are what nfsstat printed for
// the same counters.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return b
}

func assertOperations(t *testing.T, want, got map[string]uint64) {
	t.Helper()
	for name, v := range want {
		g, ok := got[name]
		assert.Truef(t, ok, "operation %q is missing", name)
		assert.Equalf(t, v, g, "operation %q", name)
	}
}

func sum(ops map[string]uint64) uint64 {
	var n uint64
	for _, v := range ops {
		n += v
	}
	return n
}

func TestDecodeOpenBSD(t *testing.T) {
	s, err := decodeOpenBSD(fixture(t, "nfsstats_openbsd.bin"), binary.LittleEndian)
	require.NoError(t, err)

	ops := map[string]uint64{
		"null": 0, "getattr": 37, "setattr": 5, "lookup": 149, "readlink": 10, "read": 330,
		"write": 440, "create": 5, "remove": 20, "rename": 5, "link": 5, "symlink": 5,
		"mkdir": 5, "rmdir": 5, "readdir": 10, "readdirplus": 0, "access": 32, "mknod": 5,
		"fsstat": 7, "fsinfo": 2, "pathconf": 0, "commit": 10,
	}
	assert.Equal(t, ops, s.NFSClientStats.Operations)
	assert.Equal(t, ops, s.NFSServerStats.Operations)
	assert.Equal(t, sum(ops), s.NFSClientStats.Calls)
	assert.Equal(t, sum(ops), s.NFSServerStats.Calls)

	assert.Equal(t, uint64(1087), s.RPCClientStats.Calls)
	assert.Equal(t, uint64(2), s.RPCClientStats.Retrans)
	for _, f := range []StatField{StatFieldCalls, StatFieldRetrans, StatFieldTimeouts, StatFieldBadXIDs, StatFieldBadCalls} {
		assert.True(t, s.RPCClientStats.Has(f), f)
	}
	assert.False(t, s.RPCClientStats.Has(StatFieldNewCreds))
	assert.False(t, s.RPCClientStats.Has(StatFieldTCPCalls))
	assert.Equal(t, []StatField{StatFieldDupChecks, StatFieldDupReqs}, s.RPCServerStats.Reported)
	assert.Equal(t, []StatField{StatFieldCalls}, s.NFSServerStats.Reported)
}

func TestDecodeNetBSD(t *testing.T) {
	s, err := decodeNetBSD(fixture(t, "nfsstats_netbsd.bin"), binary.LittleEndian)
	require.NoError(t, err)

	ops := map[string]uint64{
		"null": 0, "getattr": 94, "setattr": 10, "lookup": 198, "access": 140, "readlink": 20,
		"read": 320, "write": 189, "create": 10, "mkdir": 10, "symlink": 10, "mknod": 10,
		"remove": 40, "rmdir": 10, "rename": 10, "link": 10, "readdir": 24, "readdirplus": 0,
		"fsstat": 14, "fsinfo": 4, "pathconf": 0, "commit": 20,
	}
	assert.Equal(t, ops, s.NFSClientStats.Operations)
	assert.Equal(t, ops, s.NFSServerStats.Operations)
	assert.Equal(t, uint64(1143), s.NFSClientStats.Calls)
	assert.Equal(t, uint64(1143), s.NFSServerStats.Calls)
	assert.Equal(t, uint64(1143), s.RPCClientStats.Calls)
	assert.Equal(t, uint64(4), s.RPCClientStats.Retrans)
	assert.Equal(t, uint64(1143), s.RPCServerStats.DupChecks)
	assert.Equal(t, uint64(0), s.RPCServerStats.DupReqs)
}

func TestDecodeDragonFly(t *testing.T) {
	s, err := decodeDragonFly(fixture(t, "nfsstats_dragonfly.bin"), binary.LittleEndian)
	require.NoError(t, err)

	ops := map[string]uint64{
		"null": 0, "getattr": 0, "setattr": 5, "lookup": 130, "access": 27, "readlink": 10,
		"read": 80, "write": 80, "create": 5, "mkdir": 5, "symlink": 5, "mknod": 5,
		"remove": 20, "rmdir": 5, "rename": 5, "link": 5, "readdir": 10, "readdirplus": 0,
		"fsstat": 10, "fsinfo": 2, "pathconf": 0, "commit": 0,
	}
	assert.Equal(t, ops, s.NFSClientStats.Operations)
	assert.Equal(t, uint64(409), s.NFSClientStats.Calls)
	assert.Equal(t, uint64(409), s.RPCClientStats.Calls)
	assert.Equal(t, uint64(2), s.RPCClientStats.Retrans)

	// The two mounts, which nfsstat does not print.
	ops["null"] = 2
	assert.Equal(t, ops, s.NFSServerStats.Operations)
	assert.Equal(t, uint64(411), s.NFSServerStats.Calls)
}

// setWords32 overwrites 32-bit counters by index.
func setWords32(b []byte, words map[int]uint32) {
	for i, v := range words {
		binary.LittleEndian.PutUint32(b[i*4:], v)
	}
}

func TestDecodeReplyCache(t *testing.T) {
	b := fixture(t, "nfsstats_netbsd.bin")
	// In progress, idempotent hits, other hits, misses.
	setWords32(b, map[int]uint32{75: 1, 76: 20, 77: 300, 78: 4000})
	s, err := decodeNetBSD(b, binary.LittleEndian)
	require.NoError(t, err)
	assert.Equal(t, uint64(321), s.RPCServerStats.DupReqs)
	assert.Equal(t, uint64(4321), s.RPCServerStats.DupChecks)
}

// A total of counters that wrap at 2^32 has to wrap there too. Otherwise one
// counter wrapping looks like a reset to a large value.
func TestDecode32BitTotalsWrap(t *testing.T) {
	b := fixture(t, "nfsstats_netbsd.bin")
	before, err := decodeNetBSD(b, binary.LittleEndian)
	require.NoError(t, err)

	const read = 16 + 6 // index of the client's read counter
	setWords32(b, map[int]uint32{read: 1<<32 - 1})
	s, err := decodeNetBSD(b, binary.LittleEndian)
	require.NoError(t, err)
	assert.Equal(t, uint64(1<<32-1), s.NFSClientStats.Operations["read"])
	assert.Equal(t, before.NFSClientStats.Calls-320-1, s.NFSClientStats.Calls)
}

func TestDecodeFreeBSD(t *testing.T) {
	s, err := decodeFreeBSD(fixture(t, "nfsstats_freebsd.bin"), binary.LittleEndian, 8)
	require.NoError(t, err)

	// From `nfsstat -e -c`.
	assertOperations(t, map[string]uint64{
		"null": 0, "getattr": 144, "setattr": 15, "lookup": 605, "readlink": 30, "read": 168,
		"write": 120, "create": 15, "remove": 60, "rename": 15, "link": 15, "symlink": 15,
		"mkdir": 15, "rmdir": 15, "readdir": 30, "readdirplus": 0, "access": 72, "mknod": 15,
		"fsstat": 14, "fsinfo": 4, "pathconf": 14, "commit": 15, "v4_setclientid": 0,
		"v4_setclientid_confirm": 0, "v4_lock": 0, "v4_open": 10, "v4_open_confirm": 0,
		"v4_clone": 0,
	}, s.NFSClientStats.Operations)
	assert.Len(t, s.NFSClientStats.Operations, 72)
	assert.Equal(t, uint64(1443), s.RPCClientStats.Calls)
	assert.Equal(t, s.RPCClientStats.Calls, s.NFSClientStats.Calls)
	// The kernel has fields for these two, but never counts them.
	assert.False(t, s.RPCClientStats.Has(StatFieldRetrans))
	assert.False(t, s.RPCClientStats.Has(StatFieldBadXIDs))
	assert.True(t, s.RPCClientStats.Has(StatFieldTimeouts))
	assert.True(t, s.RPCClientStats.Has(StatFieldBadCalls))

	// From `nfsstat -e -s`.
	assertOperations(t, map[string]uint64{
		"null": 0, "getattr": 778, "setattr": 15, "lookup": 609, "readlink": 30, "read": 168,
		"write": 120, "create": 10, "remove": 65, "rename": 15, "link": 15, "symlink": 10,
		"mkdir": 10, "rmdir": 10, "readdir": 30, "readdirplus": 0, "access": 72, "mknod": 10,
		"fsstat": 14, "fsinfo": 4, "pathconf": 14, "commit": 15, "v4_lookupp": 10,
		"v4_open": 15, "v4_open_downgrade": 0, "v4_getfh": 177, "v4_close": 15,
		"v4_putfh": 618, "v4_putrootfh": 2, "v4_restorefh": 5, "v4_savefh": 10,
		"v4_create": 15, "v4_removexattr": 0,
	}, s.NFSServerStats.Operations)
	assert.Len(t, s.NFSServerStats.Operations, 83)
	assert.Equal(t, uint64(858), s.RPCServerStats.DupChecks)
	assert.Equal(t, uint64(0), s.RPCServerStats.DupReqs)

	assert.Equal(t, uint64(11010048), s.NFSServerStats.ReadBytes)
	assert.Equal(t, uint64(7864320), s.NFSServerStats.WriteBytes)
	// The operations are not calls, since one NFSv4 call holds several.
	assert.Equal(t, []StatField{StatFieldReadBytes, StatFieldWriteBytes}, s.NFSServerStats.Reported)
}

// On 386 a 64-bit counter is aligned to 4 bytes, so everything after the
// leading version number and the cache size moves down.
func TestDecodeFreeBSD386(t *testing.T) {
	b := fixture(t, "nfsstats_freebsd.bin")
	const intOffset = 8 + 210*8
	packed := append([]byte{}, b[:4]...)
	packed = append(packed, b[8:intOffset+4]...)
	packed = append(packed, b[intOffset+8:]...)

	want, err := decodeFreeBSD(b, binary.LittleEndian, 8)
	require.NoError(t, err)
	got, err := decodeFreeBSD(packed, binary.LittleEndian, 4)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.NotZero(t, got.NFSServerStats.WriteBytes)
}

func TestDecodeSize(t *testing.T) {
	for name, decode := range map[string]func([]byte) (*StatsStat, error){
		"openbsd":   func(b []byte) (*StatsStat, error) { return decodeOpenBSD(b, binary.LittleEndian) },
		"netbsd":    func(b []byte) (*StatsStat, error) { return decodeNetBSD(b, binary.LittleEndian) },
		"dragonfly": func(b []byte) (*StatsStat, error) { return decodeDragonFly(b, binary.LittleEndian) },
		"freebsd":   func(b []byte) (*StatsStat, error) { return decodeFreeBSD(b, binary.LittleEndian, 8) },
	} {
		t.Run(name, func(t *testing.T) {
			b := fixture(t, "nfsstats_"+name+".bin")
			want, err := decode(b)
			require.NoError(t, err)
			got, err := decode(append(b, make([]byte, 64)...))
			require.NoError(t, err)
			assert.Equal(t, want, got)

			for _, n := range []int{0, 3, 100, 300} {
				_, err := decode(b[:n])
				require.Errorf(t, err, "%d bytes", n)
			}
		})
	}
}

func TestParseKstat(t *testing.T) {
	s := parseKstat(string(fixture(t, "kstat_illumos.txt")))

	assert.Equal(t, uint64(1575), s.RPCClientStats.Calls)
	assert.Equal(t, uint64(1575), s.RPCClientStats.TCPCalls)
	assert.Equal(t, uint64(0), s.RPCClientStats.UDPCalls)
	assert.True(t, s.RPCClientStats.Has(StatFieldUDPCalls))
	assert.True(t, s.RPCClientStats.Has(StatFieldNewCreds))
	assert.True(t, s.RPCClientStats.Has(StatFieldRetrans))

	assert.Equal(t, uint64(1581), s.RPCServerStats.Calls)
	assert.Equal(t, uint64(1581), s.RPCServerStats.TCPCalls)
	assert.Equal(t, uint64(300), s.RPCServerStats.DupChecks)

	// NFSv2 and v3 together make 972 calls, NFSv4 makes 574.
	assert.Equal(t, uint64(1546), s.NFSClientStats.Calls)
	assert.Equal(t, uint64(16), s.NFSClientStats.ClTooMany)
	assert.Equal(t, uint64(978+577), s.NFSServerStats.Calls)
	assert.False(t, s.NFSServerStats.Has(StatFieldPublicV2))

	assertOperations(t, map[string]uint64{
		"v2_getattr": 0, "v3_lookup": 140, "v3_readdirplus": 20, "v4_compound": 574, "v4_putfh": 572,
	}, s.NFSClientStats.Operations)
	assertOperations(t, map[string]uint64{
		"v2_null": 0, "v3_write": 160, "v4_null": 3, "v4_compound": 574, "v4_setclientid_confirm": 3,
	}, s.NFSServerStats.Operations)
	assert.NotContains(t, s.NFSServerStats.Operations, "v3_class")
}

// kstat adds these lines to every kstat, and RDMA counts only in the total.
func TestParseKstatOtherLines(t *testing.T) {
	s := parseKstat("nfs:0:rfsproccnt_v3:class\tmisc\n" +
		"nfs:0:rfsproccnt_v3:crtime\t27.5\n" +
		"nfs:0:rfsproccnt_v3:snaptime\t99\n" +
		"nfs:0:rfsproccnt_v3:read\t7\n" +
		"unix:0:rpc_cots_client:calls\t10\n" +
		"unix:0:rpc_rdma_client:calls\t5\n" +
		"unix:0:rpc_rdma_client:rchunks\t5\n" +
		"broken line\nnfs:0\t1\n")
	assert.Equal(t, map[string]uint64{"v3_read": 7}, s.NFSServerStats.Operations)
	assert.Equal(t, uint64(15), s.RPCClientStats.Calls)
	assert.Equal(t, uint64(10), s.RPCClientStats.TCPCalls)
	assert.Equal(t, []StatField{StatFieldCalls, StatFieldTCPCalls}, s.RPCClientStats.Reported)
}

// Oracle Solaris 11.4 counts NFSv4.1 apart from NFSv4.0. It also has an
// nfs_server instance 0, which its nfsstat does not show.
func TestParseKstatSolaris(t *testing.T) {
	s := parseKstat("nfs:0:nfs_client:calls\t100\n" +
		"nfs:0:nfs4_client:calls\t20\n" +
		"nfs:0:nfs41_client:calls\t3\n" +
		"nfs:0:nfs41_client:nametoolong\t1\n" +
		"nfs:0:rfsreqcnt_v4:getattr\t5\n" +
		"nfs:0:rfsreqcnt_v41:getattr\t6\n" +
		"nfs:0:rfsproccnt_v41:sequence\t7\n" +
		"nfs:0:nfs_server:calls\t1000\n" +
		"nfs:3:nfs_server:calls\t30\n" +
		"nfs:4:nfs_server:calls\t4\n")
	assert.Equal(t, uint64(123), s.NFSClientStats.Calls)
	assert.Equal(t, map[string]uint64{"v4_getattr": 5, "v41_getattr": 6}, s.NFSClientStats.Operations)
	assert.Equal(t, uint64(34), s.NFSServerStats.Calls)
	assert.Equal(t, map[string]uint64{"v41_sequence": 7}, s.NFSServerStats.Operations)
}

func TestParseNfsstatVersion4(t *testing.T) {
	s := newStats()
	parseNfsstat(string(fixture(t, "nfsstat_aix_v4.txt")), s)

	assert.Equal(t, uint64(97), s.RPCServerStats.Calls)
	assert.Equal(t, uint64(97), s.RPCServerStats.TCPCalls)
	assert.Equal(t, uint64(19), s.RPCServerStats.DupChecks)
	assert.Equal(t, uint64(128), s.RPCClientStats.Calls)
	assert.Equal(t, uint64(94), s.RPCClientStats.TCPCalls)
	assert.Equal(t, uint64(34), s.RPCClientStats.UDPCalls)
	assert.Equal(t, uint64(94), s.NFSServerStats.Calls)
	assert.Equal(t, uint64(93), s.NFSClientStats.Calls)
	assert.True(t, s.NFSServerStats.Has(StatFieldPublicV2))
	assert.True(t, s.NFSClientStats.Has(StatFieldClTooMany))
	assert.False(t, s.NFSServerStats.Has(StatFieldThreads))

	assertOperations(t, map[string]uint64{
		// The version 4 tables must not overwrite these.
		"v3_getattr": 10, "v3_access": 7, "v3_readdir+": 1, "v3_commit": 5,
		"v4_null": 0, "v4_compound": 54, "v4_access": 1, "v4_getattr": 25, "v4_putfh": 50,
		"v4_open_confirm": 10, "v4_open_downgrade": 0, "v4_setclientid": 1,
		"v4_setclientid_confirm": 1, "v4_release_lockowner": 0, "v4_delegpurge": 0,
		"v4_delegreturn": 0, "v4_write": 5,
	}, s.NFSServerStats.Operations)
	assertOperations(t, map[string]uint64{
		"v3_getattr": 10, "v4_lookup": 9, "v4_open": 15, "v4_open_confirm": 10, "v4_close": 10,
		"v4_setclientid": 1, "v4_setclientid_confirm": 1, "v4_fsinfo": 0, "v4_delegreturn": 0,
		"v4_pcl_stat": 0,
	}, s.NFSClientStats.Operations)
}

// Every numeric field has a constant, and its value is the field's JSON name.
func TestStatFieldNames(t *testing.T) {
	s := newStats()
	for _, c := range []counters{&s.RPCClientStats, &s.RPCServerStats, &s.NFSClientStats, &s.NFSServerStats} {
		fields := c.fields()
		for i, f := range fields {
			*f.value = uint64(i + 1)
		}
		b, err := json.Marshal(c)
		require.NoError(t, err)
		var m map[string]any
		require.NoError(t, json.Unmarshal(b, &m))
		numbers := 0
		for _, v := range m {
			if _, ok := v.(float64); ok {
				numbers++
			}
		}
		assert.Len(t, fields, numbers)
		for i, f := range fields {
			assert.InDelta(t, i+1, m[string(f.name)], 0, "%T %s", c, f.name)
		}
	}
}

func TestStatsStrings(t *testing.T) {
	s := newStats()
	for _, v := range []any{*s, s.RPCClientStats, s.RPCServerStats, s.NFSClientStats, s.NFSServerStats} {
		str, ok := v.(interface{ String() string })
		require.Truef(t, ok, "%T has no String method", v)
		b, err := json.Marshal(v)
		require.NoError(t, err)
		assert.Equal(t, string(b), str.String(), reflect.TypeOf(v))
	}
}
