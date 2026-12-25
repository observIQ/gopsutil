// SPDX-License-Identifier: BSD-3-Clause
package disk

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// illumos prints the kstat_io times in nanoseconds.
const kstatDiskIllumos = `sd:0:sd0:nread	99235305
sd:0:sd0:nwritten	24117248
sd:0:sd0:rcnt	2
sd:0:sd0:reads	4495
sd:0:sd0:rlentime	34878334465
sd:0:sd0:rtime	19990251112
sd:0:sd0:wcnt	1
sd:0:sd0:wlentime	16810494
sd:0:sd0:writes	1289
sd:0:sd0:wtime	16717446
lofi:1:lofi1:nread	49788928
lofi:1:lofi1:nwritten	0
lofi:1:lofi1:rcnt	0
lofi:1:lofi1:reads	8931
lofi:1:lofi1:rlentime	4672621645
lofi:1:lofi1:rtime	3237603109
lofi:1:lofi1:wcnt	0
lofi:1:lofi1:wlentime	3359231366
lofi:1:lofi1:writes	0
lofi:1:lofi1:wtime	541389895
`

// Oracle Solaris prints the same times in seconds.
const kstatDiskSolaris = `sd:2:sd2:nread	852047106
sd:2:sd2:nwritten	2939158528
sd:2:sd2:rcnt	3
sd:2:sd2:reads	10921
sd:2:sd2:rlentime	178.385563325
sd:2:sd2:rtime	48.651535724
sd:2:sd2:wcnt	0
sd:2:sd2:wlentime	0.716931867
sd:2:sd2:writes	41472
sd:2:sd2:wtime	0.712417851
`

func TestSunosIOCountersIllumos(t *testing.T) {
	got, err := sunosIOCounters(kstatDiskIllumos, false, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]IOCountersStat{
		"sd0": {
			Name:           "sd0",
			ReadBytes:      99235305,
			WriteBytes:     24117248,
			ReadCount:      4495,
			WriteCount:     1289,
			IoTime:         19990, // rtime, as iostat %b
			WeightedIO:     34895, // wlentime + rlentime
			IopsInProgress: 3,     // wcnt + rcnt
		},
		"lofi1": {
			Name:       "lofi1",
			ReadBytes:  49788928,
			ReadCount:  8931,
			IoTime:     3237,
			WeightedIO: 8031,
		},
	}, got)
}

func TestSunosIOCountersSolaris(t *testing.T) {
	got, err := sunosIOCounters(kstatDiskSolaris, true, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]IOCountersStat{
		"sd2": {
			Name:           "sd2",
			ReadBytes:      852047106,
			WriteBytes:     2939158528,
			ReadCount:      10921,
			WriteCount:     41472,
			IoTime:         48651,
			WeightedIO:     179102,
			IopsInProgress: 3,
		},
	}, got)
}

func TestSunosIOCountersNames(t *testing.T) {
	got, err := sunosIOCounters(kstatDiskIllumos, false, []string{"lofi1"})
	require.NoError(t, err)
	assert.Len(t, got, 1)
	assert.Contains(t, got, "lofi1")
}

// A zone can have no disk statistics at all.
func TestSunosIOCountersNoDisk(t *testing.T) {
	got, err := sunosIOCounters("", false, nil)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestSunosIOCountersInvalidValue(t *testing.T) {
	_, err := sunosIOCounters("sd:0:sd0:nread\tx\n", false, nil)
	require.Error(t, err)
	_, err = sunosIOCounters("sd:0:sd0:rtime\tx\n", true, nil)
	require.Error(t, err)
}
