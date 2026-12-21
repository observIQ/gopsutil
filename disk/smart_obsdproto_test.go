// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Offsets printed by a C program against the OpenBSD 8.0 amd64 headers
// (dev/ic/nvmeio.h, dev/biovar.h). struct scsireq matches NetBSD's.
func TestOpenBSDNVMePT(t *testing.T) {
	le := binary.LittleEndian
	assert.Equal(t, uint64(3271060992), uint64(obsdNVMePassthroughCmd))
	b, err := obsdEncodeNVMePT(nvmeCmdGetHealthLog(), 0x1000, 512, 0x2000)
	require.NoError(t, err)
	require.Len(t, b, 760)
	assert.Equal(t, uint8(0x02), b[696])
	assert.Equal(t, uint32(0xFFFFFFFF), le.Uint32(b[700:]))
	assert.Equal(t, uint32(0x007F8002), le.Uint32(b[704:]))
	assert.Equal(t, uint64(0x2000), le.Uint64(b[728:]), "pt_status")
	assert.Equal(t, uint32(20), le.Uint32(b[736:]), "pt_statuslen")
	assert.Equal(t, uint64(0x1000), le.Uint64(b[744:]), "pt_databuf")
	assert.Equal(t, uint32(512), le.Uint32(b[752:]))

	b, err = obsdEncodeNVMePT(nvmeCmdIdentifyController(), 0x1000, 4096, 0x2000)
	require.NoError(t, err)
	assert.Equal(t, uint32(1), le.Uint32(b[704:]), "CNS 01h")
	assert.Equal(t, uint32(0), le.Uint32(b[700:]))
	_, err = obsdEncodeNVMePT(nvmeAdminCommand{Opcode: 0x80}, 0, 0, 0)
	require.ErrorIs(t, err, errSMARTCommandNotAllowed)

	// struct nvme_pt_status: ps_flags holds the completion status word.
	st := make([]byte, 20)
	require.NoError(t, nvmeStatusErr(obsdDecodePTStatus(st)))
	le.PutUint32(st[8:], 0x02<<1)
	require.ErrorIs(t, nvmeStatusErr(obsdDecodePTStatus(st)), ErrSMARTNotSupported)
}

func TestOpenBSDDiskList(t *testing.T) {
	assert.Equal(t, []nbsdDisk{
		{name: "sd0", kind: fbsdDiskSCSI},
		{name: "sd1", kind: fbsdDiskSCSI},
		{name: "wd0", kind: fbsdDiskATA},
	}, obsdDiskList("sd0:cc43a3e0385bfe99,sd1:,cd0:,wd0:1234,vnd0:,rd0:"))
	assert.Empty(t, obsdDiskList(""))
}
