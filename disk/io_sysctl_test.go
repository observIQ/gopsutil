// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures are raw hw.iostats output from NetBSD/amd64 VMs. The expected
// values were printed from the same buffer by a C program built against the
// host's sys/iostat.h.
func TestParseIoSysctlFixtures(t *testing.T) {
	tests := []struct {
		release string
		want    IOCountersStat
	}{
		{"10.2-amd64", IOCountersStat{Name: "sd0", ReadCount: 3463, WriteCount: 315, ReadBytes: 67590144, WriteBytes: 3887616, IoTime: 1442}},
		{"11.1-amd64", IOCountersStat{Name: "sd0", ReadCount: 3756, WriteCount: 317, ReadBytes: 74598400, WriteBytes: 3920384, IoTime: 1543}},
	}
	for _, tt := range tests {
		t.Run(tt.release, func(t *testing.T) {
			buf, err := os.ReadFile("testdata/netbsd/" + tt.release + "/hw.iostats")
			require.NoError(t, err)
			got, err := parseIoSysctl(buf, binary.LittleEndian)
			require.NoError(t, err)
			assert.Equal(t, []IOCountersStat{tt.want}, got)
		})
	}
}

func ioSysctlRecord(order binary.ByteOrder, name string, typ, busy int32) []byte {
	b := make([]byte, sizeOfIoSysctl)
	copy(b, name)
	order.PutUint32(b[16:], uint32(busy))
	order.PutUint32(b[20:], uint32(typ))
	order.PutUint64(b[72:], 11)  // rxfer
	order.PutUint64(b[80:], 22)  // rbytes
	order.PutUint64(b[88:], 33)  // wxfer
	order.PutUint64(b[96:], 44)  // wbytes
	order.PutUint32(b[64:], 2)   // time_sec
	order.PutUint32(b[68:], 5e5) // time_usec
	return b
}

func TestParseIoSysctlTypesAndOrder(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		t.Run(order.String(), func(t *testing.T) {
			var buf []byte
			buf = append(buf, ioSysctlRecord(order, "wd0", 0, 2)...)  // IOSTAT_DISK
			buf = append(buf, ioSysctlRecord(order, "st0", 1, 0)...)  // IOSTAT_TAPE
			buf = append(buf, ioSysctlRecord(order, "nfs0", 2, 0)...) // IOSTAT_NFS
			got, err := parseIoSysctl(buf, order)
			require.NoError(t, err)
			require.Len(t, got, 1, "only disks are reported")
			assert.Equal(t, IOCountersStat{
				Name: "wd0", ReadCount: 11, ReadBytes: 22, WriteCount: 33, WriteBytes: 44,
				IoTime: 2500, IopsInProgress: 2,
			}, got[0])
		})
	}
}

func TestParseIoSysctlPartialRecord(t *testing.T) {
	_, err := parseIoSysctl(make([]byte, sizeOfIoSysctl+1), binary.LittleEndian)
	require.Error(t, err)
}
