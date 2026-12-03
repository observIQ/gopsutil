// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && !ppc64

package process

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/internal/common"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
)

type MemoryInfoExStat struct{}

func pidsWithContext(ctx context.Context) ([]int32, error) {
	var ret []int32
	procs, err := ProcessesWithContext(ctx)
	if err != nil {
		return ret, nil
	}

	for _, p := range procs {
		ret = append(ret, p.Pid)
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
	name := common.IntToString(k.Comm[:])

	if len(name) >= 15 {
		cmdlineSlice, err := p.CmdlineSliceWithContext(ctx)
		if err != nil {
			return "", err
		}
		if len(cmdlineSlice) > 0 {
			extendedName := filepath.Base(cmdlineSlice[0])
			if strings.HasPrefix(extendedName, name) {
				name = extendedName
			}
		}
	}

	return name, nil
}

func (p *Process) CwdWithContext(_ context.Context) (string, error) {
	mib := []int32{CTLKern, KernProcCwd, p.Pid}
	buf, _, err := common.CallSyscall(mib)
	if err != nil {
		return "", err
	}
	return common.ByteToString(buf), nil
}

func (*Process) ExeWithContext(_ context.Context) (string, error) {
	return "", common.ErrNotImplementedError
}

func (p *Process) CmdlineSliceWithContext(_ context.Context) ([]string, error) {
	return p.procArgs(KernProcArgv, "KERN_PROC_ARGV")
}

// procArgs reads kern.proc_args for the process: KernProcArgv for the command
// line or KernProcEnv for the environment.
func (p *Process) procArgs(what int32, whatName string) ([]string, error) {
	mib := []int32{CTLKern, KernProcArgs, p.Pid, what}
	buf, _, err := common.CallSyscall(mib)
	if err != nil {
		return nil, err
	}

	/* From man sysctl(2):
	The buffer pointed to by oldp is filled with an array of char
	pointers followed by the strings themselves. The last char
	pointer is a NULL pointer. */
	var strParts []string
	if len(buf) == 0 {
		return strParts, nil
	}
	r := bytes.NewReader(buf)
	baseAddr := uintptr(unsafe.Pointer(&buf[0]))
	for {
		argvp, err := readPtr(r)
		if err != nil {
			return nil, err
		}
		if argvp == 0 { // check for a NULL pointer
			break
		}
		offset := argvp - baseAddr
		// Reject a malformed/truncated sysctl reply whose pointers fall
		// outside buf or whose strings are not NUL-terminated, which would
		// otherwise cause the slice operations below to panic.
		if offset >= uintptr(len(buf)) {
			return nil, fmt.Errorf("malformed %s reply for pid %d: pointer out of bounds", whatName, p.Pid)
		}
		idx := bytes.IndexByte(buf[offset:], 0)
		if idx < 0 {
			return nil, fmt.Errorf("malformed %s reply for pid %d: string not NUL-terminated", whatName, p.Pid)
		}
		length := uintptr(idx)
		str := string(buf[offset : offset+length])
		strParts = append(strParts, str)
	}

	return strParts, nil
}

// readPtr reads a pointer, in the host's byte order, from a given reader.
func readPtr(r io.Reader) (uintptr, error) {
	switch sizeofPtr {
	case 4:
		var p uint32
		if err := binary.Read(r, binary.NativeEndian, &p); err != nil {
			return 0, err
		}
		return uintptr(p), nil
	case 8:
		var p uint64
		if err := binary.Read(r, binary.NativeEndian, &p); err != nil {
			return 0, err
		}
		return uintptr(p), nil
	default:
		return 0, errors.New("unsupported pointer size")
	}
}

func (p *Process) CmdlineWithContext(ctx context.Context) (string, error) {
	argv, err := p.CmdlineSliceWithContext(ctx)
	if err != nil {
		return "", err
	}
	return strings.Join(argv, " "), nil
}

func (p *Process) createTimeWithContext(_ context.Context) (int64, error) {
	k, err := p.getKProc()
	if err != nil {
		return 0, err
	}
	return int64(k.Ustart_sec)*1000 + int64(k.Ustart_usec)/1000, nil
}

func (p *Process) StatusWithContext(_ context.Context) ([]string, error) {
	k, err := p.getKProc()
	if err != nil {
		return []string{""}, err
	}
	var s string
	switch k.Stat {
	case SIDL:
	case SRUN:
	case SONPROC:
		s = Running
	case SSLEEP:
		s = Sleep
	case SSTOP:
		s = Stop
	case SDEAD:
		s = Zombie
	}

	return []string{s}, nil
}

// ForegroundWithContext reports whether the process is in the foreground
// process group of its controlling terminal, the test ps(1) uses for "+".
func (p *Process) ForegroundWithContext(_ context.Context) (bool, error) {
	k, err := p.getKProc()
	if err != nil {
		return false, err
	}
	const psControlt = 0x1 // PS_CONTROLT, sys/proc.h
	return k.Psflags&psControlt != 0 && k.X_pgid == k.Tpgid, nil
}

func (p *Process) UidsWithContext(_ context.Context) ([]uint32, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}

	uids := make([]uint32, 0, 3)

	uids = append(uids, uint32(k.Ruid), uint32(k.Uid), uint32(k.Svuid))

	return uids, nil
}

func (p *Process) GidsWithContext(_ context.Context) ([]uint32, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}

	gids := make([]uint32, 0, 3)
	gids = append(gids, uint32(k.Rgid), uint32(k.Ngroups), uint32(k.Svgid))

	return gids, nil
}

func (p *Process) GroupsWithContext(_ context.Context) ([]uint32, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}

	groups := make([]uint32, k.Ngroups)
	for i := int16(0); i < k.Ngroups; i++ {
		groups[i] = uint32(k.Groups[i])
	}

	return groups, nil
}

func (p *Process) TerminalWithContext(_ context.Context) (string, error) {
	k, err := p.getKProc()
	if err != nil {
		return "", err
	}

	ttyNr := uint64(k.Tdev)

	termmap, err := getTerminalMap()
	if err != nil {
		return "", err
	}

	return termmap[ttyNr], nil
}

func (p *Process) NiceWithContext(_ context.Context) (int32, error) {
	k, err := p.getKProc()
	if err != nil {
		return 0, err
	}
	return int32(k.Nice), nil
}

func (p *Process) IOCountersWithContext(_ context.Context) (*IOCountersStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &IOCountersStat{
		ReadCount:  uint64(k.Uru_inblock),
		WriteCount: uint64(k.Uru_oublock),
	}, nil
}

func (*Process) NumThreadsWithContext(_ context.Context) (int32, error) {
	/* not supported, just return 1 */
	return 1, nil
}

func (p *Process) TimesWithContext(_ context.Context) (*cpu.TimesStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &cpu.TimesStat{
		CPU:    "cpu",
		User:   float64(k.Uutime_sec) + float64(k.Uutime_usec)/1000000,
		System: float64(k.Ustime_sec) + float64(k.Ustime_usec)/1000000,
	}, nil
}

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
		RSS: uint64(k.Vm_rssize) * pageSize,
		VMS: uint64(k.Vm_tsize) + uint64(k.Vm_dsize) +
			uint64(k.Vm_ssize),
	}, nil
}

func (p *Process) ChildrenWithContext(ctx context.Context) ([]*Process, error) {
	procs, err := ProcessesWithContext(ctx)
	if err != nil {
		return nil, nil
	}
	ret := make([]*Process, 0, len(procs))
	for _, proc := range procs {
		ppid, err := proc.PpidWithContext(ctx)
		if err != nil {
			continue
		}
		if ppid == p.Pid {
			ret = append(ret, proc)
		}
	}
	sort.Slice(ret, func(i, j int) bool { return ret[i].Pid < ret[j].Pid })
	return ret, nil
}

func (*Process) MemoryInfoExWithContext(_ context.Context) (*MemoryInfoExStat, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) ConnectionsWithContext(_ context.Context) ([]net.ConnectionStat, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) ConnectionsMaxWithContext(_ context.Context, _ int) ([]net.ConnectionStat, error) {
	return nil, common.ErrNotImplementedError
}

func ProcessesWithContext(ctx context.Context) ([]*Process, error) {
	results := []*Process{}

	buf, length, err := callKernProcSyscall(KernProcAll, 0)
	if err != nil {
		return results, err
	}

	// get kinfo_proc size
	count := int(length / uint64(sizeOfKinfoProc))

	// parse buf to procs
	for i := 0; i < count; i++ {
		b := buf[i*sizeOfKinfoProc : (i+1)*sizeOfKinfoProc]
		k, err := parseKinfoProc(b)
		if err != nil {
			continue
		}
		p, err := NewProcessWithContext(ctx, int32(k.Pid))
		if err != nil {
			continue
		}

		results = append(results, p)
	}

	return results, nil
}

const (
	kernFile      = 73 // KERN_FILE
	kernFileByPID = 2  // KERN_FILE_BYPID
)

func (p *Process) NumFDsWithContext(_ context.Context) (int32, error) {
	buf, length, err := common.CallSyscall([]int32{CTLKern, kernFile, kernFileByPID, p.Pid, sizeOfOpenBSDKinfoFile, math.MaxInt32})
	if err != nil {
		return 0, err
	}
	if length > uint64(len(buf)) {
		return 0, fmt.Errorf("kern.file: length %d past a %d-byte buffer", length, len(buf))
	}
	return countFixedKinfoFileFDs(buf[:length], binary.NativeEndian, sizeOfOpenBSDKinfoFile, openBSDKinfoFileFDOffset)
}

func (p *Process) EnvironWithContext(_ context.Context) ([]string, error) {
	return p.procArgs(KernProcEnv, "KERN_PROC_ENV")
}

func (p *Process) getKProc() (*KinfoProc, error) {
	buf, length, err := callKernProcSyscall(KernProcPID, p.Pid)
	if err != nil {
		return nil, err
	}
	if length != sizeOfKinfoProc {
		return nil, errors.New("unexpected size of KinfoProc")
	}

	k, err := parseKinfoProc(buf)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// callKernProcSyscall reads kern.proc entries. The element count in the MIB
// is left at its maximum: the kernel fills only as many as fit in the buffer,
// which CallSyscall sizes from the first call.
func callKernProcSyscall(op, arg int32) ([]byte, uint64, error) {
	buf, length, err := common.CallSyscall([]int32{CTLKern, KernProc, op, arg, sizeOfKinfoProc, math.MaxInt32})
	if err != nil {
		return nil, length, err
	}
	if length == 0 {
		return nil, 0, errors.New("empty KinfoProc")
	}
	return buf, length, nil
}

func (*Process) SignalsPendingWithContext(_ context.Context) (SignalInfoStat, error) {
	return SignalInfoStat{}, common.ErrNotImplementedError
}

// NumCtxSwitchesWithContext reports the main thread's context switches, as ps
// shows them. OpenBSD's kinfo_proc has no process-wide total.
func (p *Process) NumCtxSwitchesWithContext(_ context.Context) (*NumCtxSwitchesStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &NumCtxSwitchesStat{
		Voluntary:   int64(k.Uru_nvcsw),
		Involuntary: int64(k.Uru_nivcsw),
	}, nil
}

// PageFaultsWithContext reports the main thread's faults, as ps shows them.
// OpenBSD's kinfo_proc has no process-wide total and no child counts.
func (p *Process) PageFaultsWithContext(_ context.Context) (*PageFaultsStat, error) {
	k, err := p.getKProc()
	if err != nil {
		return nil, err
	}
	return &PageFaultsStat{
		MinorFaults: k.Uru_minflt,
		MajorFaults: k.Uru_majflt,
	}, nil
}
