// SPDX-License-Identifier: BSD-3-Clause
package mem

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sunosKstatVM = "cpu:0:vm:as_fault\t63265\ncpu:0:vm:class\tmisc\ncpu:0:vm:maj_fault\t3\n" +
	"cpu:0:vm:pgpgin\t48\ncpu:0:vm:pgpgout\t2\ncpu:0:vm:anonpgin\t5\ncpu:0:vm:anonpgout\t7\n" +
	"cpu:0:vm:crtime\t23.955961358\n" +
	"cpu:1:vm:as_fault\t100\ncpu:1:vm:maj_fault\t1\ncpu:1:vm:pgpgin\t2\ncpu:1:vm:pgpgout\t3\n" +
	"cpu:1:vm:anonpgin\t1\ncpu:1:vm:anonpgout\t1\n" +
	"cpu:1:vm:pgswapin\t99\ncpu:1:vm:pgswapout\t99\n" + // whole processes swapped out, not paging
	"cpu:1:sys:anonpgin\t99\n"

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

// Oracle Solaris 11.4 CBE (11.4.90) adds an "encrypted" column to swap -l.
const solarisCBESwapL = "swapfile                 dev            swaplo      blocks        free encrypted\n" +
	"/dev/zvol/dsk/rpool/swap 231,5               0     4194304     4194296       yes\n"

func TestSunOSSwapDevices_SolarisCBE(t *testing.T) {
	d, err := sunosSwapDevices(context.Background(), fakeSunOSRunner{swapOut: solarisCBESwapL}.run, "/usr/sbin/swap")
	require.NoError(t, err)
	require.Len(t, d, 1)
	assert.Equal(t, "/dev/zvol/dsk/rpool/swap", d[0].Name)
	assert.Equal(t, uint64(4194296*512), d[0].FreeBytes)
	assert.Equal(t, uint64(8*512), d[0].UsedBytes)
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

// fakeSunOSCommands answers each command, by base name, with canned output or an error.
type fakeSunOSCommands map[string]struct {
	out string
	err error
}

func (f fakeSunOSCommands) run(_ context.Context, name string, _ ...string) ([]byte, error) {
	r, ok := f[filepath.Base(name)]
	if !ok {
		return nil, errors.New("unexpected command " + name)
	}
	return []byte(r.out), r.err
}

func pages(n int64) func() (int64, error) { return func() (int64, error) { return n, nil } }

func failingPages() (int64, error) { return 0, errors.New("sysconf failed") }

const (
	gib           = 1024 * 1024 * 1024
	sunosPageSize = 4096
	sunosPrtconf  = "System Configuration:  Oracle Corporation  i86pc\nMemory size: 16384 Megabytes\n"
)

// sunosZoneMemory is a non-global zone with 8 GiB of physical memory, 3 GiB of it available.
func sunosZoneMemory(physcap string) (sunosMemory, fakeSunOSCommands) {
	cmds := fakeSunOSCommands{
		"zonename": {out: "gpz\n"},
		"kstat":    {out: physcap},
		"swap":     {out: sunosSwapL},
	}
	return sunosMemory{
		run:         cmds.run,
		swapPath:    "/usr/sbin/swap",
		pageSize:    sunosPageSize,
		physPages:   pages(8 * gib / sunosPageSize),
		avPhysPages: pages(3 * gib / sunosPageSize),
	}, cmds
}

// sunosGlobalMemory is the global zone, where prtconf reports 16 GiB and 4 GiB is available.
func sunosGlobalMemory() (sunosMemory, fakeSunOSCommands) {
	cmds := fakeSunOSCommands{
		"zonename": {out: "global\n"},
		"prtconf":  {out: sunosPrtconf},
		"pagesize": {out: "4096\n"},
		"swap":     {out: sunosSwapL},
	}
	return sunosMemory{
		run:         cmds.run,
		swapPath:    "/usr/sbin/swap",
		pageSize:    sunosPageSize,
		physPages:   pages(16 * gib / sunosPageSize),
		avPhysPages: pages(4 * gib / sunosPageSize),
	}, cmds
}

func TestSunOSZoneMemoryCapacity(t *testing.T) {
	for _, tc := range []struct {
		name     string
		kstatOut string
		kstatErr error
		want     uint64
	}{
		// A capped zone reports its capped-memory physical cap in bytes.
		{name: "capped", kstatOut: "memory_cap:1:capped:physcap\t2147483648\n", want: 2147483648},
		// OmniOS reports an uncapped zone's physcap as a huge sentinel, not as a limit.
		{name: "uncapped sentinel", kstatOut: "memory_cap:1:open:physcap\t17592186040320\n", want: 8 * gib},
		// A cap of 0 means no cap.
		{name: "uncapped zero", kstatOut: "memory_cap:1:open:physcap\t0\n", want: 8 * gib},
		// A cap above the memory the zone can see does not limit it.
		{name: "cap above physical", kstatOut: "memory_cap:1:big:physcap\t17179869184\n", want: 8 * gib},
		// Systems without the physcap kstat have no cap to report.
		{name: "no physcap kstat", kstatOut: "", want: 8 * gib},
		{name: "kstat fails", kstatOut: "kstat: no matching statistics\n", kstatErr: errors.New("exit status 1"), want: 8 * gib},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, cmds := sunosZoneMemory("")
			cmds["kstat"] = struct {
				out string
				err error
			}{tc.kstatOut, tc.kstatErr}
			got, err := m.zoneMemoryCapacity(context.Background())
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSunOSZoneMemoryCapacity_Errors(t *testing.T) {
	for _, out := range []string{
		"memory_cap:1:a:physcap\t1\nmemory_cap:2:b:physcap\t2\n",
		"memory_cap:1:a:physcap\tx\n",
	} {
		m, _ := sunosZoneMemory(out)
		_, err := m.zoneMemoryCapacity(context.Background())
		assert.Error(t, err, out)
	}
}

func TestSunOSPhysicalMemory(t *testing.T) {
	m := sunosMemory{pageSize: sunosPageSize, physPages: pages(1024)}
	got, err := m.physicalMemory()
	require.NoError(t, err)
	assert.Equal(t, uint64(1024*sunosPageSize), got)

	m.physPages = failingPages
	_, err = m.physicalMemory()
	assert.EqualError(t, err, "sysconf failed")
}

func TestSunOSVirtualMemory_Global(t *testing.T) {
	m, _ := sunosGlobalMemory()
	v, err := m.virtualMemory(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(16*gib), v.Total)
	assert.Equal(t, uint64(4*gib), v.Available)
	assert.Equal(t, uint64(4*gib), v.Free)
	assert.Equal(t, uint64(12*gib), v.Used)
	assert.InDelta(t, 75.0, v.UsedPercent, 0.0001)
	assert.Equal(t, uint64(4194296*512), v.SwapTotal)
	assert.Equal(t, uint64(4182096*512), v.SwapFree)
}

// A non-global zone reports what sysconf(_SC_AVPHYS_PAGES) leaves it: on illumos, its cap
// minus its resident memory when capped, and the system's free memory when not.
func TestSunOSVirtualMemory_Zone(t *testing.T) {
	for _, tc := range []struct {
		name, physcap string
		total, used   uint64
		usedPercent   float64
	}{
		{name: "capped", physcap: "memory_cap:1:gpz:physcap\t4294967296\n", total: 4 * gib, used: 1 * gib, usedPercent: 25},
		{name: "uncapped", physcap: "memory_cap:1:gpz:physcap\t17592186040320\n", total: 8 * gib, used: 5 * gib, usedPercent: 62.5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := sunosZoneMemory(tc.physcap)
			v, err := m.virtualMemory(context.Background())
			require.NoError(t, err)
			assert.Equal(t, tc.total, v.Total)
			assert.Equal(t, uint64(3*gib), v.Available)
			assert.Equal(t, uint64(3*gib), v.Free)
			assert.Equal(t, tc.used, v.Used)
			assert.InDelta(t, tc.usedPercent, v.UsedPercent, 0.0001)
			assert.Equal(t, uint64(4194296*512), v.SwapTotal)
		})
	}
}

// Solaris may report the system's free memory to a capped zone, which can be more than the
// cap. Available never exceeds Total.
func TestSunOSVirtualMemory_ZoneAvailableAboveCap(t *testing.T) {
	m, _ := sunosZoneMemory("memory_cap:1:gpz:physcap\t2147483648\n")
	v, err := m.virtualMemory(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(2*gib), v.Total)
	assert.Equal(t, uint64(2*gib), v.Available)
	assert.Equal(t, uint64(2*gib), v.Free)
	assert.Zero(t, v.Used)
	assert.Zero(t, v.UsedPercent)
}

// Swap is best effort: VirtualMemory still reports memory when swap -l fails.
func TestSunOSVirtualMemory_SwapFails(t *testing.T) {
	m, cmds := sunosGlobalMemory()
	cmds["swap"] = struct {
		out string
		err error
	}{"swap: permission denied\n", errors.New("exit status 1")}
	v, err := m.virtualMemory(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(16*gib), v.Total)
	assert.Zero(t, v.SwapTotal)
}

func TestSunOSVirtualMemory_Errors(t *testing.T) {
	failed := struct {
		out string
		err error
	}{"", errors.New("exit status 1")}
	for _, tc := range []struct {
		name  string
		setup func() sunosMemory
		want  string
	}{
		{name: "zonename fails", want: "exit status 1", setup: func() sunosMemory {
			m, cmds := sunosGlobalMemory()
			cmds["zonename"] = failed
			return m
		}},
		{name: "prtconf fails", want: "exit status 1", setup: func() sunosMemory {
			m, cmds := sunosGlobalMemory()
			cmds["prtconf"] = failed
			return m
		}},
		{name: "prtconf without memory size", want: "memory size not contained in output of prtconf", setup: func() sunosMemory {
			m, cmds := sunosGlobalMemory()
			cmds["prtconf"] = struct {
				out string
				err error
			}{"System Configuration:  Oracle Corporation  i86pc\n", nil}
			return m
		}},
		{name: "prtconf memory size overflows", want: "value out of range", setup: func() sunosMemory {
			m, cmds := sunosGlobalMemory()
			cmds["prtconf"] = struct {
				out string
				err error
			}{"Memory size: 99999999999999999999999 Megabytes\n", nil}
			return m
		}},
		{name: "pagesize fails", want: "exit status 1", setup: func() sunosMemory {
			m, cmds := sunosGlobalMemory()
			cmds["pagesize"] = failed
			return m
		}},
		{name: "pagesize not a number", want: "invalid syntax", setup: func() sunosMemory {
			m, cmds := sunosGlobalMemory()
			cmds["pagesize"] = struct {
				out string
				err error
			}{"four\n", nil}
			return m
		}},
		{name: "global avphys fails", want: "sysconf failed", setup: func() sunosMemory {
			m, _ := sunosGlobalMemory()
			m.avPhysPages = failingPages
			return m
		}},
		{name: "zone phys fails", want: "sysconf failed", setup: func() sunosMemory {
			m, _ := sunosZoneMemory("memory_cap:1:gpz:physcap\t2147483648\n")
			m.physPages = failingPages
			return m
		}},
		{name: "zone avphys fails", want: "sysconf failed", setup: func() sunosMemory {
			m, _ := sunosZoneMemory("memory_cap:1:gpz:physcap\t2147483648\n")
			m.avPhysPages = failingPages
			return m
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.setup().virtualMemory(context.Background())
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}
