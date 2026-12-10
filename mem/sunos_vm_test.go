// SPDX-License-Identifier: BSD-3-Clause
package mem

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sunosKstatVM = "cpu:0:vm:as_fault\t63265\ncpu:0:vm:class\tmisc\ncpu:0:vm:maj_fault\t3\n" +
	"cpu:0:vm:pgpgin\t48\ncpu:0:vm:pgpgout\t2\ncpu:0:vm:pgswapin\t5\ncpu:0:vm:pgswapout\t7\n" +
	"cpu:0:vm:crtime\t23.955961358\n" +
	"cpu:1:vm:as_fault\t100\ncpu:1:vm:maj_fault\t1\ncpu:1:vm:pgpgin\t2\ncpu:1:vm:pgpgout\t3\n" +
	"cpu:1:vm:pgswapin\t1\ncpu:1:vm:pgswapout\t1\n" +
	"cpu:1:sys:pgswapin\t99\n"

func TestParseSunOSKstatVM(t *testing.T) {
	s, err := parseSunOSKstatVM(sunosKstatVM, 4096)
	require.NoError(t, err)
	// The swap and paging counters are pages, reported in bytes as on Linux and the BSDs.
	assert.Equal(t, uint64(6*4096), s.Sin)
	assert.Equal(t, uint64(8*4096), s.Sout)
	assert.Equal(t, uint64(50*4096), s.PgIn)
	assert.Equal(t, uint64(5*4096), s.PgOut)
	// The fault counters are counts.
	assert.Equal(t, uint64(63365), s.PgFault)
	assert.Equal(t, uint64(4), s.PgMajFault)
}

func TestParseSunOSKstatVM_Empty(t *testing.T) {
	_, err := parseSunOSKstatVM("", 1)
	assert.Error(t, err)
}

func TestSunOSSwapTotals(t *testing.T) {
	total, free := sunosSwapTotals([]*SwapDevice{{UsedBytes: 100, FreeBytes: 900}, {UsedBytes: 0, FreeBytes: 1000}})
	assert.Equal(t, uint64(2000), total)
	assert.Equal(t, uint64(1900), free)
}

func TestSunOSNoSwapDevices(t *testing.T) {
	assert.True(t, sunosNoSwapDevices("No swap devices configured\n"))
	assert.False(t, sunosNoSwapDevices("swapfile             dev    swaplo   blocks     free\n"))
}

func TestParseSunOSKstatVM_BadValue(t *testing.T) {
	_, err := parseSunOSKstatVM("cpu:0:vm:pgpgin\tx\n", 4096)
	assert.Error(t, err)
}

func TestSunOSSwapPath(t *testing.T) {
	found := func(string) (string, error) { return "/sbin/swap", nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	assert.Equal(t, "/sbin/swap", sunosSwapPath(found))
	assert.Equal(t, "/usr/sbin/swap", sunosSwapPath(missing))
}

const sunosSwapL = "swapfile             dev    swaplo   blocks     free\n" +
	"/dev/zvol/dsk/rpool/swap 268,1         8  4194296  4182096\n"

// fakeSunOSRunner answers swap -l and kstat with canned output or errors.
type fakeSunOSRunner struct {
	swapOut, kstatOut string
	swapErr, kstatErr error
}

func (f fakeSunOSRunner) run(_ context.Context, name string, _ ...string) ([]byte, error) {
	if strings.HasSuffix(name, "swap") {
		return []byte(f.swapOut), f.swapErr
	}
	if name == "kstat" {
		return []byte(f.kstatOut), f.kstatErr
	}
	return nil, errors.New("unexpected command " + name)
}

func TestSunOSSwapDevices(t *testing.T) {
	d, err := sunosSwapDevices(context.Background(), fakeSunOSRunner{swapOut: sunosSwapL}.run, "/usr/sbin/swap")
	require.NoError(t, err)
	require.Len(t, d, 1)
	assert.Equal(t, uint64(4182096*512), d[0].FreeBytes)
	assert.Equal(t, uint64((4194296-4182096)*512), d[0].UsedBytes)
}

// swap -l exits 1 and prints the message on stderr when no device is configured.
func TestSunOSSwapDevices_None(t *testing.T) {
	f := fakeSunOSRunner{swapOut: "No swap devices configured\n", swapErr: errors.New("exit status 1")}
	d, err := sunosSwapDevices(context.Background(), f.run, "/usr/sbin/swap")
	require.NoError(t, err)
	assert.Empty(t, d)
}

func TestSunOSSwapDevices_Error(t *testing.T) {
	f := fakeSunOSRunner{swapOut: "swap: permission denied\n", swapErr: errors.New("exit status 1")}
	_, err := sunosSwapDevices(context.Background(), f.run, "/usr/sbin/swap")
	assert.Error(t, err)
}

func TestSunOSSwapMemory(t *testing.T) {
	f := fakeSunOSRunner{swapOut: sunosSwapL, kstatOut: sunosKstatVM}
	s, err := sunosSwapMemory(context.Background(), f.run, "/usr/sbin/swap", 4096)
	require.NoError(t, err)
	assert.Equal(t, uint64(4194296*512), s.Total)
	assert.Equal(t, uint64(4182096*512), s.Free)
	assert.Equal(t, uint64((4194296-4182096)*512), s.Used)
	assert.InDelta(t, float64(4194296-4182096)/4194296*100, s.UsedPercent, 0.0001)
	assert.Equal(t, uint64(50*4096), s.PgIn)
	assert.Equal(t, uint64(63365), s.PgFault)
}

func TestSunOSSwapMemory_NoDevices(t *testing.T) {
	f := fakeSunOSRunner{swapOut: "No swap devices configured\n", swapErr: errors.New("exit status 1"), kstatOut: sunosKstatVM}
	// SPARC uses 8 KiB pages.
	s, err := sunosSwapMemory(context.Background(), f.run, "/sbin/swap", 8192)
	require.NoError(t, err)
	assert.Zero(t, s.Total)
	assert.Zero(t, s.UsedPercent)
	assert.Equal(t, uint64(6*8192), s.Sin)
}

// swap -l can fail where the vm kstats still work, for example when a non-global zone may not
// list the swap devices. SwapMemory then reports the counters with zero device totals.
func TestSunOSSwapMemory_SwapListFails(t *testing.T) {
	f := fakeSunOSRunner{swapOut: "swap: permission denied\n", swapErr: errors.New("exit status 1"), kstatOut: sunosKstatVM}
	s, err := sunosSwapMemory(context.Background(), f.run, "/usr/sbin/swap", 4096)
	require.NoError(t, err)
	assert.Zero(t, s.Total)
	assert.Zero(t, s.Free)
	assert.Equal(t, uint64(8*4096), s.Sout)
}

func TestSunOSSwapMemory_KstatFails(t *testing.T) {
	f := fakeSunOSRunner{swapOut: sunosSwapL, kstatErr: errors.New("exit status 1")}
	_, err := sunosSwapMemory(context.Background(), f.run, "/usr/sbin/swap", 4096)
	assert.Error(t, err)
}

func TestSunOSSwapMemory_NoKstats(t *testing.T) {
	f := fakeSunOSRunner{swapOut: sunosSwapL, kstatOut: "\n"}
	_, err := sunosSwapMemory(context.Background(), f.run, "/usr/sbin/swap", 4096)
	assert.Error(t, err)
}

func TestParseSwapsCommandOutputSunOS(t *testing.T) {
	for _, bad := range []string{
		"",
		"swapfile dev\n",
		"name dev swaplo blocks free\n",
		"swapfile dev swaplo size free\n",
		"swapfile dev swaplo blocks left\n",
		"swapfile dev swaplo blocks free\n/dev/x 1,1\n",
		"swapfile dev swaplo blocks free\n/dev/x 1,1 8 x 1\n",
		"swapfile dev swaplo blocks free\n/dev/x 1,1 8 1 x\n",
	} {
		_, err := parseSwapsCommandOutput(bad)
		assert.Error(t, err, bad)
	}
}
