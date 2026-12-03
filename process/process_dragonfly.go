// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package process

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/internal/common"
	"github.com/shirou/gopsutil/v4/net"
)

// sysctl names from DragonFly's sys/sysctl.h.
const (
	ctlKern          = 1  // CTL_KERN
	kernProc         = 14 // KERN_PROC
	kernFile         = 15 // KERN_FILE
	kernProcAll      = 0  // KERN_PROC_ALL
	kernProcPID      = 1  // KERN_PROC_PID
	kernProcArgs     = 7  // KERN_PROC_ARGS
	kernProcCwd      = 8  // KERN_PROC_CWD
	kernProcPathname = 9  // KERN_PROC_PATHNAME

)

type (
	MemoryInfoExStat struct{}
	MemoryMapsStat   struct{}
)

// kinfoProcs reads kern.proc records. Without KERN_PROC_FLAG_LWP the kernel
// returns one record per process with its threads summed.
func kinfoProcs(mib ...int32) ([]dragonflyKinfoProc, error) {
	buf, length, err := common.CallSyscall(append([]int32{ctlKern, kernProc}, mib...))
	if err != nil {
		return nil, err
	}
	if length > uint64(len(buf)) {
		return nil, fmt.Errorf("kern.proc: length %d past a %d-byte buffer", length, len(buf))
	}
	return parseDragonFlyKinfoProcs(buf[:length], binary.NativeEndian)
}

func (p *Process) getKProc() (*dragonflyKinfoProc, error) {
	ks, err := kinfoProcs(kernProcPID, p.Pid)
	if err != nil {
		return nil, err
	}
	if len(ks) != 1 {
		return nil, ErrorProcessNotRunning
	}
	return &ks[0], nil
}

// procString reads a kern.proc value for the process that the kernel returns
// as bytes: the arguments, working directory or executable path.
func (p *Process) procString(what int32) ([]byte, error) {
	buf, length, err := common.CallSyscall([]int32{ctlKern, kernProc, what, p.Pid})
	if err != nil {
		return nil, err
	}
	if length > uint64(len(buf)) {
		return nil, fmt.Errorf("kern.proc: length %d past a %d-byte buffer", length, len(buf))
	}
	return buf[:length], nil
}

func pidsWithContext(_ context.Context) ([]int32, error) {
	ks, err := kinfoProcs(kernProcAll)
	if err != nil {
		return nil, err
	}
	ret := make([]int32, 0, len(ks))
	for i := range ks {
		ret = append(ret, ks[i].Pid)
	}
	return ret, nil
}

func ProcessesWithContext(ctx context.Context) ([]*Process, error) {
	pids, err := pidsWithContext(ctx)
	if err != nil {
		return nil, err
	}
	ret := make([]*Process, 0, len(pids))
	for _, pid := range pids {
		p, err := NewProcessWithContext(ctx, pid)
		if err != nil {
			continue
		}
		ret = append(ret, p)
	}
	return ret, nil
}

func (p *Process) PpidWithContext(_ context.Context) (int32, error) {
	k, err := p.getKProc()
	if err != nil {
		return 0, err
	}
	return k.Ppid, nil
}

func (p *Process) NameWithContext(ctx context.Context) (string, error) {
	k, err := p.getKProc()
	if err != nil {
		return "", err
	}
	name := k.Comm
	// kp_comm keeps at most MAXCOMLEN bytes. Take a longer name from argv[0]
	// when it starts with the truncated one.
	if len(name) >= dragonflyCommLen-1 {
		argv, err := p.CmdlineSliceWithContext(ctx)
		if err == nil && len(argv) > 0 {
			if extended := filepath.Base(argv[0]); strings.HasPrefix(extended, name) {
				name = extended
			}
		}
	}
	return name, nil
}

func (*Process) TgidWithContext(_ context.Context) (int32, error) {
	return 0, common.ErrNotImplementedError
}

func (p *Process) ExeWithContext(_ context.Context) (string, error) {
	buf, err := p.procString(kernProcPathname)
	if err != nil {
		return "", err
	}
	return common.ByteToString(buf), nil
}

func (p *Process) CwdWithContext(_ context.Context) (string, error) {
	buf, err := p.procString(kernProcCwd)
	if err != nil {
		return "", err
	}
	return common.ByteToString(buf), nil
}

func (p *Process) CmdlineSliceWithContext(_ context.Context) ([]string, error) {
	buf, err := p.procString(kernProcArgs)
	if err != nil {
		return nil, err
	}
	return splitNulStrings(buf), nil
}

func (p *Process) CmdlineWithContext(ctx context.Context) (string, error) {
	argv, err := p.CmdlineSliceWithContext(ctx)
	if err != nil {
		return "", err
	}
	return strings.Join(argv, " "), nil
}

// EnvironWithContext is not implemented: DragonFly has no sysctl for another
// process's environment.
func (*Process) EnvironWithContext(_ context.Context) ([]string, error) {
	return nil, common.ErrNotImplementedError
}

func (p *Process) createTimeWithContext(_ context.Context) (int64, error) {
	k, err := p.getKProc()
	if err != nil {
		return 0, err
	}
	return k.StartSec*1000 + k.StartUsec/1000, nil
}

func (p *Process) StatusWithContext(_ context.Context) ([]string, error) {
	k, err := p.getKProc()
	if err != nil {
		return []string{""}, err
	}
	return []string{k.status()}, nil
}

func (p *Process) ForegroundWithContext(_ context.Context) (bool, error) {
	k, err := p.getKProc()
	if err != nil {
		return false, err
	}
	return k.foreground(), nil
}

func (p *Process) UidsWithContext(_ context.Context) ([]uint32, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return []uint32{k.RUID, k.UID, k.SvUID}, nil
}

// GidsWithContext reports the real, effective and saved gids. The effective
// gid is the first entry of the group list.
func (p *Process) GidsWithContext(_ context.Context) ([]uint32, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	egid := k.RGID
	if len(k.Groups) > 0 {
		egid = k.Groups[0]
	}
	return []uint32{k.RGID, egid, k.SvGID}, nil
}

func (p *Process) GroupsWithContext(_ context.Context) ([]uint32, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return k.Groups, nil
}

func (p *Process) TerminalWithContext(_ context.Context) (string, error) {
	k, err := p.getKProc()
	if err != nil {
		return "", err
	}
	termmap, err := getTerminalMap()
	if err != nil {
		return "", err
	}
	return termmap[uint64(k.Tdev)], nil
}

func (p *Process) NiceWithContext(_ context.Context) (int32, error) {
	k, err := p.getKProc()
	if err != nil {
		return 0, err
	}
	return k.Nice, nil
}

func (*Process) IOniceWithContext(_ context.Context) (int32, error) {
	return 0, common.ErrNotImplementedError
}

func (*Process) RlimitWithContext(_ context.Context) ([]RlimitStat, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) RlimitUsageWithContext(_ context.Context, _ bool) ([]RlimitStat, error) {
	return nil, common.ErrNotImplementedError
}

// IOCountersWithContext reports block input and output operations. DragonFly
// keeps no per-process byte counts.
func (p *Process) IOCountersWithContext(_ context.Context) (*IOCountersStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &IOCountersStat{
		ReadCount:  k.Inblock,
		WriteCount: k.Oublock,
	}, nil
}

func (p *Process) NumCtxSwitchesWithContext(_ context.Context) (*NumCtxSwitchesStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &NumCtxSwitchesStat{
		Voluntary:   int64(k.Nvcsw),
		Involuntary: int64(k.Nivcsw),
	}, nil
}

// NumFDsWithContext counts the process's descriptors in kern.file, which
// lists every open descriptor on the system.
func (p *Process) NumFDsWithContext(_ context.Context) (int32, error) {
	buf, length, err := common.CallSyscall([]int32{ctlKern, kernFile})
	if err != nil {
		return 0, err
	}
	if length > uint64(len(buf)) {
		return 0, fmt.Errorf("kern.file: length %d past a %d-byte buffer", length, len(buf))
	}
	return countDragonFlyFDs(buf[:length], binary.NativeEndian, p.Pid)
}

func (p *Process) NumThreadsWithContext(_ context.Context) (int32, error) {
	k, err := p.getKProc()
	if err != nil {
		return 0, err
	}
	return k.Nthreads, nil
}

func (*Process) ThreadsWithContext(_ context.Context) (map[int32]*cpu.TimesStat, error) {
	return nil, common.ErrNotImplementedError
}

func (p *Process) TimesWithContext(_ context.Context) (*cpu.TimesStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &cpu.TimesStat{
		CPU:    "cpu",
		User:   float64(k.UserUsec) / 1e6,
		System: float64(k.SystemUsec) / 1e6,
	}, nil
}

func (*Process) CPUAffinityWithContext(_ context.Context) ([]int32, error) {
	return nil, common.ErrNotImplementedError
}

// MemoryInfoWithContext reports the resident set and the size of the address
// space in bytes, the values ps(1) shows as RSS and VSZ.
func (p *Process) MemoryInfoWithContext(_ context.Context) (*MemoryInfoStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &MemoryInfoStat{
		RSS: uint64(k.VMRssize) * uint64(os.Getpagesize()),
		VMS: k.VMMapSize,
	}, nil
}

func (*Process) MemoryInfoExWithContext(_ context.Context) (*MemoryInfoExStat, error) {
	return nil, common.ErrNotImplementedError
}

// PageFaultsWithContext reports the process's own faults. The kernel reports
// no child counts here.
func (p *Process) PageFaultsWithContext(_ context.Context) (*PageFaultsStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &PageFaultsStat{
		MinorFaults: k.Minflt,
		MajorFaults: k.Majflt,
	}, nil
}

func (p *Process) ChildrenWithContext(ctx context.Context) ([]*Process, error) {
	ks, err := kinfoProcs(kernProcAll)
	if err != nil {
		return nil, err
	}
	var ret []*Process
	for i := range ks {
		if ks[i].Ppid != p.Pid {
			continue
		}
		child, err := NewProcessWithContext(ctx, ks[i].Pid)
		if err != nil {
			continue
		}
		ret = append(ret, child)
	}
	sort.Slice(ret, func(i, j int) bool { return ret[i].Pid < ret[j].Pid })
	return ret, nil
}

func (*Process) OpenFilesWithContext(_ context.Context) ([]OpenFilesStat, error) {
	return nil, common.ErrNotImplementedError
}

func (p *Process) ConnectionsWithContext(ctx context.Context) ([]net.ConnectionStat, error) {
	return net.ConnectionsPidWithContext(ctx, "all", p.Pid)
}

func (p *Process) ConnectionsMaxWithContext(ctx context.Context, maxConn int) ([]net.ConnectionStat, error) {
	return net.ConnectionsPidMaxWithContext(ctx, "all", p.Pid, maxConn)
}

func (*Process) MemoryMapsWithContext(_ context.Context, _ bool) (*[]MemoryMapsStat, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) SignalsPendingWithContext(_ context.Context) (SignalInfoStat, error) {
	return SignalInfoStat{}, common.ErrNotImplementedError
}
