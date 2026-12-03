// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && !ppc64

package disk

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCountersFromDiskstats(t *testing.T) {
	var d Diskstats
	d.Rxfer, d.Wxfer = 10, 20
	d.Rbytes, d.Wbytes = 4096, 8192
	d.Busy = 3
	d.Time.Sec, d.Time.Usec = 12, 345678

	got := countersFromDiskstats(d, "sd0")
	assert.Equal(t, "sd0", got.Name)
	assert.Equal(t, uint64(10), got.ReadCount)
	assert.Equal(t, uint64(8192), got.WriteBytes)
	assert.Equal(t, uint64(3), got.IopsInProgress, "ds_busy is the number of operations in flight")
	assert.Equal(t, uint64(12345), got.IoTime, "ds_time is the busy time, reported in milliseconds")
}
