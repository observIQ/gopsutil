// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package process

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/internal/common"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
)

// sysctl names from NetBSD's sys/sysctl.h.
const (
	ctlKern          = 1  // CTL_KERN
	kernProc2        = 47 // KERN_PROC2
	kernProcArgs     = 48 // KERN_PROC_ARGS
	kernFile2        = 77 // KERN_FILE2
	kernProcAll      = 0  // KERN_PROC_ALL
	kernProcPID      = 1  // KERN_PROC_PID
	kernProcArgv     = 1  // KERN_PROC_ARGV
	kernProcEnv      = 3  // KERN_PROC_ENV
	kernProcPathname = 5  // KERN_PROC_PATHNAME
	kernProcCwd      = 6  // KERN_PROC_CWD
	kernFileByPID    = 2  // KERN_FILE_BYPID

	eprocCtty = 0x01 // EPROC_CTTY
	nzero     = 20   // NZERO, the nice value p_nice is stored relative to
	maxComLen = 16   // MAXCOMLEN, the longest name p_comm keeps
)

type (
	MemoryInfoExStat struct{}
	MemoryMapsStat   struct{}
)

// kinfoProc2s reads kern.proc2 records. The element count in the MIB is left
// at its maximum: the kernel fills only as many as fit in the buffer, which
// CallSyscall sizes from the first call.
func kinfoProc2s(op, arg int32) ([]kinfoProc2, error) {
	buf, length, err := common.CallSyscall([]int32{ctlKern, kernProc2, op, arg, sizeOfKinfoProc2, math.MaxInt32})
	if err != nil {
		return nil, err
	}
	if length > uint64(len(buf)) || length%sizeOfKinfoProc2 != 0 {
		return nil, fmt.Errorf("kern.proc2: length %d does not fit %d-byte records in a %d-byte buffer", length, sizeOfKinfoProc2, len(buf))
	}
	ret := make([]kinfoProc2, 0, length/sizeOfKinfoProc2)
	for off := 0; off < int(length); off += sizeOfKinfoProc2 {
		k, err := parseKinfoProc2(buf[off:off+sizeOfKinfoProc2], binary.NativeEndian)
		if err != nil {
			return nil, err
		}
		ret = append(ret, k)
	}
	return ret, nil
}

func (p *Process) getKProc() (*kinfoProc2, error) {
	ks, err := kinfoProc2s(kernProcPID, p.Pid)
	if err != nil {
		return nil, err
	}
	if len(ks) != 1 {
		return nil, ErrorProcessNotRunning
	}
	return &ks[0], nil
}

// procArgs reads one kern.proc_args value for the process. NetBSD returns it
// as NUL-separated strings.
func (p *Process) procArgs(what int32) ([]byte, error) {
	buf, length, err := common.CallSyscall([]int32{ctlKern, kernProcArgs, p.Pid, what})
	if err != nil {
		return nil, err
	}
	if length > uint64(len(buf)) {
		return nil, fmt.Errorf("kern.proc_args: length %d past a %d-byte buffer", length, len(buf))
	}
	return buf[:length], nil
}

func pidsWithContext(_ context.Context) ([]int32, error) {
	ks, err := kinfoProc2s(kernProcAll, 0)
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
	// p_comm keeps at most MAXCOMLEN bytes. Take a longer name from argv[0]
	// when it starts with the truncated one.
	if len(name) >= maxComLen {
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
	buf, err := p.procArgs(kernProcPathname)
	if err != nil {
		return "", err
	}
	return common.ByteToString(buf), nil
}

func (p *Process) CwdWithContext(_ context.Context) (string, error) {
	buf, err := p.procArgs(kernProcCwd)
	if err != nil {
		return "", err
	}
	return common.ByteToString(buf), nil
}

func (p *Process) CmdlineSliceWithContext(_ context.Context) ([]string, error) {
	buf, err := p.procArgs(kernProcArgv)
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

func (p *Process) EnvironWithContext(_ context.Context) ([]string, error) {
	buf, err := p.procArgs(kernProcEnv)
	if err != nil {
		return nil, err
	}
	return splitNulStrings(buf), nil
}

func (p *Process) createTimeWithContext(_ context.Context) (int64, error) {
	k, err := p.getKProc()
	if err != nil {
		return 0, err
	}
	return int64(k.UstartSec)*1000 + int64(k.UstartUsec)/1000, nil
}

func (p *Process) StatusWithContext(_ context.Context) ([]string, error) {
	k, err := p.getKProc()
	if err != nil {
		return []string{""}, err
	}
	return []string{netbsdStatus(*k)}, nil
}

// ForegroundWithContext reports whether the process is in the foreground
// process group of its controlling terminal, the test ps(1) uses for "+".
func (p *Process) ForegroundWithContext(_ context.Context) (bool, error) {
	k, err := p.getKProc()
	if err != nil {
		return false, err
	}
	return k.Eflag&eprocCtty != 0 && k.Pgid == k.Tpgid, nil
}

func (p *Process) UidsWithContext(_ context.Context) ([]uint32, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return []uint32{k.RUID, k.UID, k.SvUID}, nil
}

func (p *Process) GidsWithContext(_ context.Context) ([]uint32, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return []uint32{k.RGID, k.GID, k.SvGID}, nil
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

// NiceWithContext reports the nice value as nice(1) and ps(1) show it. The
// kernel stores it offset by NZERO.
func (p *Process) NiceWithContext(_ context.Context) (int32, error) {
	k, err := p.getKProc()
	if err != nil {
		return 0, err
	}
	return int32(k.Nice) - nzero, nil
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

// IOCountersWithContext reports block input and output operations. NetBSD
// keeps no per-process byte counts.
func (p *Process) IOCountersWithContext(_ context.Context) (*IOCountersStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &IOCountersStat{
		ReadCount:  k.UruInblock,
		WriteCount: k.UruOublock,
	}, nil
}

// NumCtxSwitchesWithContext reports context switches summed over every LWP.
func (p *Process) NumCtxSwitchesWithContext(_ context.Context) (*NumCtxSwitchesStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &NumCtxSwitchesStat{
		Voluntary:   int64(k.UruNvcsw),
		Involuntary: int64(k.UruNivcsw),
	}, nil
}

func (p *Process) NumFDsWithContext(_ context.Context) (int32, error) {
	buf, length, err := common.CallSyscall([]int32{ctlKern, kernFile2, kernFileByPID, p.Pid, sizeOfNetBSDKinfoFile, math.MaxInt32})
	if err != nil {
		return 0, err
	}
	if length > uint64(len(buf)) {
		return 0, fmt.Errorf("kern.file2: length %d past a %d-byte buffer", length, len(buf))
	}
	return countFixedKinfoFileFDs(buf[:length], binary.NativeEndian, sizeOfNetBSDKinfoFile, netBSDKinfoFileFDOffset)
}

func (p *Process) NumThreadsWithContext(_ context.Context) (int32, error) {
	k, err := p.getKProc()
	if err != nil {
		return 0, err
	}
	return int32(k.Nlwps), nil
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
		User:   float64(k.UutimeSec) + float64(k.UutimeUsec)/1e6,
		System: float64(k.UstimeSec) + float64(k.UstimeUsec)/1e6,
	}, nil
}

func (*Process) CPUAffinityWithContext(_ context.Context) ([]int32, error) {
	return nil, common.ErrNotImplementedError
}

// MemoryInfoWithContext reports the resident set and the virtual size in
// bytes. The virtual size is p_vm_msize, which ps(1) shows as VSZ. p_vm_vsize
// also counts the whole stack reservation, about 100 MB more for most
// processes.
func (p *Process) MemoryInfoWithContext(ctx context.Context) (*MemoryInfoStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	pageSize, err := mem.GetPageSizeWithContext(ctx)
	if err != nil {
		return nil, err
	}
	return &MemoryInfoStat{
		RSS: uint64(k.VMRssize) * pageSize,
		VMS: uint64(k.VMMsize) * pageSize,
	}, nil
}

func (*Process) MemoryInfoExWithContext(_ context.Context) (*MemoryInfoExStat, error) {
	return nil, common.ErrNotImplementedError
}

// PageFaultsWithContext reports faults summed over every LWP. The kernel
// reports no child counts.
func (p *Process) PageFaultsWithContext(_ context.Context) (*PageFaultsStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &PageFaultsStat{
		MinorFaults: k.UruMinflt,
		MajorFaults: k.UruMajflt,
	}, nil
}

func (p *Process) ChildrenWithContext(ctx context.Context) ([]*Process, error) {
	ks, err := kinfoProc2s(kernProcAll, 0)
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

func (*Process) ConnectionsWithContext(_ context.Context) ([]net.ConnectionStat, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) ConnectionsMaxWithContext(_ context.Context, _ int) ([]net.ConnectionStat, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) MemoryMapsWithContext(_ context.Context, _ bool) (*[]MemoryMapsStat, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) SignalsPendingWithContext(_ context.Context) (SignalInfoStat, error) {
	return SignalInfoStat{}, common.ErrNotImplementedError
}
