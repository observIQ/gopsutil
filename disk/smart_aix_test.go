// SPDX-License-Identifier: BSD-3-Clause
//go:build aix

package disk

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func TestSMARTAIXHost(t *testing.T) {
	disks, err := common.PerfstatDiskStats()
	require.NoError(t, err)
	want := 0
	for i := range disks {
		name, adapter := common.CString(disks[i].Name[:]), common.CString(disks[i].Adapter[:])
		path, _, ok := aixSMARTNode("/dev", name, adapter)
		t.Logf("%s: adapter %q, node %q", name, adapter, path)
		if ok {
			want++
		}
	}
	m, err := SMARTWithContext(context.Background())
	var w *Warnings
	if err != nil && !errors.As(err, &w) {
		t.Fatalf("unexpected error type %T: %v", err, err)
	}
	for k, s := range m {
		t.Logf("%s: %s", k, s)
		assert.NotEqual(t, SMARTHealth(""), s.Health)
	}
	nWarn := 0
	if w != nil {
		nWarn = len(w.List)
		for _, e := range w.List {
			t.Logf("warning: %v", e)
			assert.NotContains(t, e.Error(), "invalid request field")
		}
	}
	assert.Equal(t, want, len(m)+nWarn, "every disk is a result or a warning")
	if os.Geteuid() != 0 {
		assert.Empty(t, m, "reading needs root")
	}
}

// Every SCSI disk answers INQUIRY, so this checks DK_PASSTHRU on a real
// kernel even where the disk has no health data.
func TestSMARTAIXInquiry(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	disks, err := common.PerfstatDiskStats()
	require.NoError(t, err)
	checked := 0
	for i := range disks {
		name := common.CString(disks[i].Name[:])
		path, nvme, ok := aixSMARTNode("/dev", name, common.CString(disks[i].Adapter[:]))
		if !ok || nvme {
			continue
		}
		fd, err := bsdOpen(path, unix.O_RDONLY)
		if err != nil {
			t.Logf("%s: %v", name, err)
			continue
		}
		dev := aixSCSI{fd: fd, timeout: defaultSMARTTimeout}
		b := make([]byte, 96)
		require.NoError(t, scsiRead(context.Background(), dev, scsiCDBInquiry(false, 0, 96), b), name)
		q, err := parseSCSIInquiry(b)
		require.NoError(t, err)
		t.Logf("%s: %+v", name, q)
		assert.NotEmpty(t, q.vendor, name)

		// A page code no device has: a check condition with sense data.
		r, err := dev.execSCSI(context.Background(), scsiCDBInquiry(true, 0xFE, 252), make([]byte, 252))
		t.Logf("%s: bad VPD page: %+v, %v", name, r, err)
		unix.Close(fd)
		checked++
	}
	if checked == 0 {
		t.Skip("no SCSI disk could be opened")
	}
}
