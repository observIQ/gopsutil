// SPDX-License-Identifier: BSD-3-Clause
package net

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSunosCommands maps a command, or the start of it, to its output. Any other command fails.
type fakeSunosCommands map[string]string

func (f fakeSunosCommands) run(_ context.Context, name string, arg ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, arg...), " ")
	for cmd, out := range f {
		if strings.HasPrefix(line, cmd) {
			return []byte(out), nil
		}
	}
	return nil, errors.New("no such command: " + line)
}

// Oracle Solaris 11.4: the link is net0 and its device is vioif0. The hardware counted a packet
// before the link existed.
const kstatNetSolaris = `link:0:net0:dl_idrops	0
link:0:net0:dl_odrops	0
link:0:net0:ierrors	0
link:0:net0:ipackets64	157330
link:0:net0:obytes64	5587856
link:0:net0:oerrors	0
link:0:net0:opackets64	81599
link:0:net0:rbytes64	227219827
vioif:0:phys:idrops64	5
vioif:0:phys:ierrors	1
vioif:0:phys:ipackets64	157331
vioif:0:phys:obytes64	5587856
vioif:0:phys:odrops64	6
vioif:0:phys:oerrors	2
vioif:0:phys:opackets64	81599
vioif:0:phys:rbytes64	227219901
`

func TestSunosLinkCountersSolaris(t *testing.T) {
	got, err := sunosLinkCounters(context.Background(), fakeSunosCommands{
		"kstat":                     kstatNetSolaris,
		"/usr/sbin/dladm show-phys": "net0:vioif0\n",
	}.run, true)
	require.NoError(t, err)
	assert.Equal(t, []IOCountersStat{{
		Name:        "net0",
		BytesRecv:   227219901,
		PacketsRecv: 157331,
		Errin:       1,
		Dropin:      5,
		BytesSent:   5587856,
		PacketsSent: 81599,
		Errout:      2,
		Dropout:     6,
	}}, got)
}

// A VNIC has no device, so its counters come from the link. Two zones can each have a net0, which the
// global zone lists with the name of the zone.
func TestSunosLinkCountersSolarisVNIC(t *testing.T) {
	got, err := sunosLinkCounters(context.Background(), fakeSunosCommands{
		"kstat": kstatNetSolaris + `link:0:vnic1:dl_idrops	3
link:0:vnic1:dl_odrops	4
link:0:vnic1:rbytes64	10
link:0:zone1/net0:rbytes64	20
link:0:zone2/net0:rbytes64	30
`,
		"/usr/sbin/dladm show-phys": "net0:vioif0\nnet1:e1000g0\n",
	}.run, true)
	require.NoError(t, err)
	require.Len(t, got, 4)
	assert.Equal(t, "net0", got[0].Name)
	assert.Equal(t, uint64(227219901), got[0].BytesRecv)
	assert.Equal(t, IOCountersStat{Name: "vnic1", BytesRecv: 10, Dropin: 3, Dropout: 4}, got[1])
	assert.Equal(t, IOCountersStat{Name: "zone1/net0", BytesRecv: 20}, got[2])
	assert.Equal(t, IOCountersStat{Name: "zone2/net0", BytesRecv: 30}, got[3])
}

// Without dladm the link still has its own counters.
func TestSunosLinkCountersNoDladm(t *testing.T) {
	got, err := sunosLinkCounters(context.Background(), fakeSunosCommands{"kstat": kstatNetSolaris}.run, true)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "net0", got[0].Name)
	assert.Equal(t, uint64(227219827), got[0].BytesRecv)
}

// OmniOS with an etherstub, a VNIC that was renamed to lan1 and a VNIC that a zone uses.
const kstatNetOmniOS = `link:0:gstub0:rbytes64	0
link:0:lan1:rbytes64	42
link:0:vioif0:ierrors	0
link:0:vioif0:ipackets64	220
link:0:vioif0:obytes64	49955
link:0:vioif0:oerrors	0
link:0:vioif0:opackets64	245
link:0:vioif0:rbytes64	51687
link:0:zvnic0:rbytes64	7
`

func linkNames(stats []IOCountersStat) []string {
	names := make([]string, 0, len(stats))
	for _, s := range stats {
		names = append(names, s.Name)
	}
	return names
}

func TestSunosLinkCountersIllumos(t *testing.T) {
	got, err := sunosLinkCounters(context.Background(), fakeSunosCommands{
		"kstat": kstatNetOmniOS,
	}.run, false)
	require.NoError(t, err)
	assert.Equal(t, []string{"gstub0", "lan1", "vioif0", "zvnic0"}, linkNames(got))
	assert.Equal(t, IOCountersStat{
		Name: "vioif0", BytesRecv: 51687, PacketsRecv: 220, BytesSent: 49955, PacketsSent: 245,
	}, got[2])
}

// On SmartOS each zone has a net0, and the kstats of the global zone put the zone ID before it. The ID
// changes when the zone boots, so the name of the zone is used, as dladm does on Solaris.
func TestSunosLinkCountersSmartOS(t *testing.T) {
	got, err := sunosLinkCounters(context.Background(), fakeSunosCommands{
		"kstat": `link:0:external0:rbytes64	336
link:0:external0:zonename	global
link:0:z1_net0:rbytes64	5
link:0:z1_net0:zonename	4e5fc8b8-73f0-48ce-b884-f2b63f9faada
link:0:z2_net0:rbytes64	6
link:0:z2_net0:zonename	web
link:0:z3_uplink:rbytes64	7
link:0:z3_uplink:zonename	global
`,
	}.run, false)
	require.NoError(t, err)
	assert.Equal(t, []IOCountersStat{
		{Name: "external0", BytesRecv: 336},
		{Name: "4e5fc8b8-73f0-48ce-b884-f2b63f9faada/net0", BytesRecv: 5},
		{Name: "web/net0", BytesRecv: 6},
		{Name: "z3_uplink", BytesRecv: 7},
	}, got)
}

// A zone lists only its own links, without the zone ID.
func TestSunosLinkCountersInZone(t *testing.T) {
	got, err := sunosLinkCounters(context.Background(), fakeSunosCommands{
		"kstat": "link:0:net0:rbytes64\t5\nlink:0:net0:zonename\tz1\n",
	}.run, false)
	require.NoError(t, err)
	assert.Equal(t, []string{"net0"}, linkNames(got))
}

// A zone that shares the IP stack of the global zone has no links. It sees the devices, and it uses
// them under the names that the global zone gives them.
func TestSunosLinkCountersSharedIPZone(t *testing.T) {
	for _, solaris := range []bool{false, true} {
		device := "mac"
		if solaris {
			device = "phys"
		}
		got, err := sunosLinkCounters(context.Background(), fakeSunosCommands{
			"kstat -c net -p link:::" + sunosLinkStats + " ::" + device + ":" + sunosLinkStats: "vioif:0:" + device + ":rbytes64\t44477360\n" +
				"vnic:1006:" + device + ":rbytes64\t0\n",
		}.run, solaris)
		require.NoError(t, err)
		assert.Equal(t, []IOCountersStat{{Name: "vioif0", BytesRecv: 44477360}}, got)
	}
}

func TestSunosLinkCountersErrors(t *testing.T) {
	_, err := sunosLinkCounters(context.Background(), fakeSunosCommands{}.run, false)
	require.Error(t, err)
	_, err = sunosLinkCounters(context.Background(), fakeSunosCommands{"kstat": "link:0:net0:rbytes64\tx\n"}.run, false)
	require.Error(t, err)
}
