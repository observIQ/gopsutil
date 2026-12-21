// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Offsets printed by a C program against the OmniOS r151060 headers
// (sys/scsi/impl/uscsi.h, sys/nvme.h).
func TestSolarisUscsi(t *testing.T) {
	le := binary.LittleEndian
	assert.Equal(t, uint64(1225), uint64(solUSCSICMD))
	b := solEncodeUscsi(0x1000, 16, 0x2000, 512, 0x3000, 32, 30)
	require.Len(t, b, 64)
	assert.Equal(t, uint32(8|1|65536|2|4), le.Uint32(b[0:]), "READ|SILENT|RQENABLE|DIAGNOSE|ISOLATE")
	assert.Equal(t, uint16(30), le.Uint16(b[6:]), "timeout seconds")
	assert.Equal(t, uint64(0x1000), le.Uint64(b[8:]))
	assert.Equal(t, uint64(0x2000), le.Uint64(b[16:]))
	assert.Equal(t, uint64(512), le.Uint64(b[24:]))
	assert.Equal(t, uint8(16), b[40])
	assert.Equal(t, uint8(32), b[41])
	assert.Equal(t, uint64(0x3000), le.Uint64(b[48:]))
	b = solEncodeUscsi(0x1000, 6, 0, 0, 0x3000, 32, 0)
	assert.Equal(t, uint32(1|65536|2|4), le.Uint32(b[0:]), "no data: no USCSI_READ")

	// GOOD.
	r, err := solDecodeUscsi(b, make([]byte, 32), false)
	require.NoError(t, err)
	assert.Equal(t, uint8(scsiStatusGood), r.status)
	// CHECK CONDITION: the ioctl fails with EIO, sense in uscsi_rqbuf;
	// uscsi_rqresid is the unused part of it.
	b[4] = scsiStatusCheckCondition
	b[43] = 14
	rq := make([]byte, 32)
	rq[0], rq[2] = 0x70, 0x05
	r, err = solDecodeUscsi(b, rq, true)
	require.NoError(t, err)
	assert.Equal(t, uint8(scsiStatusCheckCondition), r.status)
	assert.Len(t, r.sense, 18)
	// EIO with GOOD status is a transport error.
	b[4] = 0
	_, err = solDecodeUscsi(b, rq, true)
	require.Error(t, err)
}

func TestIllumosNVMeIoctl(t *testing.T) {
	le := binary.LittleEndian
	assert.Equal(t, uint64(1314278657), uint64(ilNVMeIOCIdentify))
	assert.Equal(t, uint64(1314278658), uint64(ilNVMeIOCGetLogpage))

	req, b, err := ilEncodeNVMe(nvmeCmdGetHealthLog(), 0x1000, true)
	require.NoError(t, err)
	assert.Equal(t, uint64(ilNVMeIOCGetLogpage), uint64(req))
	require.Len(t, b, 64)
	assert.Equal(t, uint32(0xFFFFFFFF), le.Uint32(b[0:]), "nioc_nsid")
	assert.Equal(t, uint32(2), le.Uint32(b[20:]), "nigl_lid")
	assert.Equal(t, uint32(1), le.Uint32(b[32:]), "nigl_rae")
	assert.Equal(t, uint64(512), le.Uint64(b[40:]), "nigl_len")
	assert.Equal(t, uint64(0x1000), le.Uint64(b[56:]))
	_, b, err = ilEncodeNVMe(nvmeCmdGetHealthLog(), 0x1000, false)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), le.Uint32(b[32:]), "RAE dropped")

	req, b, err = ilEncodeNVMe(nvmeCmdIdentifyController(), 0x1000, true)
	require.NoError(t, err)
	assert.Equal(t, uint64(ilNVMeIOCIdentify), uint64(req))
	require.Len(t, b, 32)
	assert.Equal(t, uint32(0), le.Uint32(b[0:]))
	assert.Equal(t, uint32(1), le.Uint32(b[16:]), "nid_cns")
	assert.Equal(t, uint64(0x1000), le.Uint64(b[24:]))

	_, _, err = ilEncodeNVMe(nvmeAdminCommand{Opcode: 0x80}, 0, true)
	require.ErrorIs(t, err, errSMARTCommandNotAllowed)

	// nvme_ioctl_common_t: drv_err, then SCT and SC.
	c := make([]byte, 16)
	require.NoError(t, ilDecodeNVMeErr(c))
	le.PutUint32(c[4:], 1)
	le.PutUint32(c[12:], 0x02)
	require.ErrorIs(t, ilDecodeNVMeErr(c), ErrSMARTNotSupported)
	le.PutUint32(c[4:], 14)
	require.ErrorIs(t, ilDecodeNVMeErr(c), ErrSMARTNotSupported)
	le.PutUint32(c[4:], 26)
	require.ErrorIs(t, ilDecodeNVMeErr(c), errILNVMeRAEUnsupported)
	le.PutUint32(c[4:], 2)
	err = ilDecodeNVMeErr(c)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrSMARTNotSupported)
}

func TestSolarisDiskList(t *testing.T) {
	assert.Equal(t, []string{"c1t1d0", "c2t1d0"}, solDiskList([]string{
		"c2t1d0p0", "c2t1d0s0", "c1t1d0", "c1t1d0p0", "c1t1d0p1", "c1t1d0s2", "c1t1d0s10", "c0t5000CCA0d0s2",
	}[:7]))
	assert.Equal(t, []string{"c0t5000CCA0d0"}, solDiskList([]string{"c0t5000CCA0d0s2", "c0t5000CCA0d0s0"}))
	assert.Empty(t, solDiskList([]string{"foo", ""}))
}

func TestIllumosNVMeController(t *testing.T) {
	ctrl, ok := ilNVMeController("../../devices/pci@0,0/pci1ae0,1f@4/blkdev@1,0:q,raw")
	assert.True(t, ok)
	assert.Equal(t, "/devices/pci@0,0/pci1ae0,1f@4:devctl", ctrl)
	ctrl, ok = ilNVMeController("../../devices/pci@0,0/pci1af4,8@3/iport@iport0/disk@1,0:q,raw")
	assert.False(t, ok)
	assert.Empty(t, ctrl)
}

func TestSolarisRawPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "disk@1,0:q,raw")
	require.NoError(t, os.WriteFile(target, nil, 0o600))
	require.NoError(t, os.Symlink(target, filepath.Join(dir, "c3t1d0p0")))
	require.NoError(t, os.Symlink(target, filepath.Join(dir, "c4t0d0s2")))
	// A link left behind by a disk that is gone (devfsadm -C removes it).
	require.NoError(t, os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "c1t0d0p0")))

	p, ok := solRawPath(dir, "c3t1d0")
	assert.True(t, ok)
	assert.Equal(t, filepath.Join(dir, "c3t1d0p0"), p)
	p, ok = solRawPath(dir, "c4t0d0")
	assert.True(t, ok)
	assert.Equal(t, filepath.Join(dir, "c4t0d0s2"), p)
	_, ok = solRawPath(dir, "c1t0d0")
	assert.False(t, ok)
}
