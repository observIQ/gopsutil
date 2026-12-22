// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Offsets printed by a C program that compiled struct sc_passthru and
// struct nvme_passthru from the AIX 7.2 TL5 SP11 headers (sys/scsi.h,
// sys/nvme.h) as LP64.
func TestAIXScPassthru(t *testing.T) {
	be := binary.BigEndian
	assert.Equal(t, 0x17, aixDKPassthru)
	cdb := scsiCDBLogSense(0x0D)
	b := aixEncodeScPassthru(cdb, 0x2000, 1024, 0x3000, 32, 30)
	require.Len(t, b, 168)
	assert.Equal(t, uint16(2), be.Uint16(b[0:]), "SCSI_VERSION_2")
	assert.Equal(t, uint8(1), b[9], "SC_SIMPLE_Q")
	assert.Equal(t, uint8(1), b[10], "B_READ")
	assert.Equal(t, uint8(1), b[11], "SC_MIX_IO: never quiesce the disk")
	assert.Equal(t, uint16(10), be.Uint16(b[14:]), "command_length")
	assert.Equal(t, uint16(32), be.Uint16(b[18:]), "autosense_length")
	assert.Equal(t, uint32(30), be.Uint32(b[20:]), "timeout seconds")
	assert.Equal(t, uint64(1024), be.Uint64(b[24:]))
	assert.Equal(t, uint64(0x2000), be.Uint64(b[48:]))
	assert.Equal(t, uint64(0x3000), be.Uint64(b[56:]))
	assert.Equal(t, cdb, b[64:74])
	assert.Equal(t, make([]byte, 168-74), b[74:])

	b = aixEncodeScPassthru(cdb, 0, 0, 0x3000, 32, 30)
	assert.Equal(t, uint8(0), b[10], "no data: B_READ clear")
}

func TestAIXScPassthruResult(t *testing.T) {
	be := binary.BigEndian
	sense := make([]byte, 32)
	sense[0], sense[2], sense[12] = 0x70, 0x05, 0x20
	req := func() []byte { return make([]byte, 168) }

	r, err := aixDecodeScPassthru(req(), sense, false)
	require.NoError(t, err)
	assert.Equal(t, scsiResult{status: scsiStatusGood}, r)

	// Check condition with autosense.
	b := req()
	b[2], b[3], b[6] = 1, scsiStatusCheckCondition, 1
	r, err = aixDecodeScPassthru(b, sense, true)
	require.NoError(t, err)
	assert.Equal(t, uint8(scsiStatusCheckCondition), r.status)
	assert.Equal(t, sense, r.sense)
	require.ErrorIs(t, scsiResultErr(r), ErrSMARTNotSupported)

	// The status is also valid when the ioctl itself succeeds.
	r, err = aixDecodeScPassthru(b, sense, false)
	require.NoError(t, err)
	assert.Equal(t, uint8(scsiStatusCheckCondition), r.status)

	// Check condition without autosense: the buffer is not sense data.
	b[6] = 0
	r, err = aixDecodeScPassthru(b, sense, true)
	require.NoError(t, err)
	assert.Empty(t, r.sense)

	// The device rejected nothing, the adapter failed.
	b = req()
	b[2], b[4], b[5] = 2, 2, 0x08
	_, err = aixDecodeScPassthru(b, sense, true)
	require.EqualError(t, err, "DK_PASSTHRU: adapter status 08h (type 2)")

	// The driver refused a field of the request.
	b = req()
	be.PutUint16(b[16:], 11)
	_, err = aixDecodeScPassthru(b, sense, true)
	require.EqualError(t, err, "DK_PASSTHRU: invalid request field 11")

	// No reason given: the caller reports the errno.
	_, err = aixDecodeScPassthru(req(), sense, true)
	require.ErrorIs(t, err, errAIXNoStatus)
}

func TestAIXNVMePassthru(t *testing.T) {
	be := binary.BigEndian
	assert.Equal(t, 0x1000, aixNVMePassthru)
	b, err := aixEncodeNVMe(nvmeCmdGetHealthLog(), 0x2000, 512, 5)
	require.NoError(t, err)
	require.Len(t, b, 168)
	assert.Equal(t, uint64(0), be.Uint64(b[0:]), "version, flags and path_id")
	assert.Equal(t, uint8(0x02), b[8])
	assert.Equal(t, uint8(0), b[9])
	assert.Equal(t, uint16(5), be.Uint16(b[10:]), "timeout seconds")
	assert.Equal(t, uint32(0xFFFFFFFF), be.Uint32(b[12:]))
	assert.Equal(t, uint32(512), be.Uint32(b[16:]))
	assert.Equal(t, uint64(0x2000), be.Uint64(b[24:]))
	assert.Equal(t, uint32(0x007F8002), be.Uint32(b[32:]), "CDW10 in host order")
	assert.Equal(t, make([]byte, 168-36), b[36:])

	_, err = aixEncodeNVMe(nvmeAdminCommand{Opcode: 0x80}, 0x2000, 512, 5)
	require.ErrorIs(t, err, errSMARTCommandNotAllowed)
}

func TestAIXNVMeResult(t *testing.T) {
	be := binary.BigEndian
	b := make([]byte, 168)
	require.NoError(t, aixDecodeNVMe(b, false))

	// Status field with the phase bit (bit 0) clear: Invalid Field.
	be.PutUint16(b[136:], 0x02<<1)
	require.ErrorIs(t, aixDecodeNVMe(b, false), ErrSMARTNotSupported)
	be.PutUint16(b[136:], 0x06<<1)
	require.EqualError(t, aixDecodeNVMe(b, false), "NVMe status 006h")

	be.PutUint16(b[136:], 0xFF01)
	require.ErrorIs(t, aixDecodeNVMe(b, true), ErrSMARTNotSupported)
	be.PutUint16(b[136:], 0xFF00)
	require.EqualError(t, aixDecodeNVMe(b, true), "NVME_PASSTHRU: driver error FF00h")
	be.PutUint16(b[136:], 0)
	require.ErrorIs(t, aixDecodeNVMe(b, true), errAIXNoStatus)
}

func TestAIXSMARTNode(t *testing.T) {
	for _, tt := range []struct {
		disk, adapter, path string
		nvme, ok            bool
	}{
		{"hdisk0", "vscsi0", "/dev/rhdisk0", false, true},
		{"hdisk12", "", "/dev/rhdisk12", false, true},
		{"hdisk3", "nvme1", "/dev/nvme1", true, true},
		{"hdisk3", "nvmex", "/dev/rhdisk3", false, true},
		{"cd0", "vscsi0", "", false, false},
		{"", "vscsi0", "", false, false},
		{"../hdisk0", "vscsi0", "", false, false},
	} {
		path, nvme, ok := aixSMARTNode("/dev", tt.disk, tt.adapter)
		assert.Equal(t, tt.path, path, tt.disk)
		assert.Equal(t, tt.nvme, nvme, tt.disk)
		assert.Equal(t, tt.ok, ok, tt.disk)
	}
}
