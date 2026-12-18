// SPDX-License-Identifier: BSD-3-Clause
package process

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/internal/common"
	"github.com/shirou/gopsutil/v4/net"
)

type MemoryMapsStat struct {
	Path         string `json:"path"`
	Rss          uint64 `json:"rss"`
	Size         uint64 `json:"size"`
	Pss          uint64 `json:"pss"`
	SharedClean  uint64 `json:"sharedClean"`
	SharedDirty  uint64 `json:"sharedDirty"`
	PrivateClean uint64 `json:"privateClean"`
	PrivateDirty uint64 `json:"privateDirty"`
	Referenced   uint64 `json:"referenced"`
	Anonymous    uint64 `json:"anonymous"`
	Swap         uint64 `json:"swap"`
}

type MemoryInfoExStat struct{}

func pidsWithContext(ctx context.Context) ([]int32, error) {
	return readPidsFromDir(common.HostProcWithContext(ctx))
}

func ProcessesWithContext(ctx context.Context) ([]*Process, error) {
	out := []*Process{}

	pids, err := PidsWithContext(ctx)
	if err != nil {
		return out, err
	}

	for _, pid := range pids {
		p, err := NewProcessWithContext(ctx, pid)
		if err != nil {
			continue
		}
		out = append(out, p)
	}

	return out, nil
}

func (p *Process) PpidWithContext(ctx context.Context) (int32, error) {
	ps, err := p.readPsinfo(ctx)
	if err != nil {
		return 0, err
	}
	return ps.ppid, nil
}

// NameWithContext returns pr_fname, the first PRFNSZ-1 bytes of the executable's name, or the
// executable's full base name when pr_fname is cut short and the path is readable.
func (p *Process) NameWithContext(ctx context.Context) (string, error) {
	ps, err := p.readPsinfo(ctx)
	if err != nil {
		return "", err
	}
	if len(ps.fname) == prfnsz-1 {
		if exe, err := p.ExeWithContext(ctx); err == nil {
			if base := filepath.Base(exe); strings.HasPrefix(base, ps.fname) {
				return base, nil
			}
		}
	}
	return ps.fname, nil
}

func (*Process) TgidWithContext(_ context.Context) (int32, error) {
	return 0, common.ErrNotImplementedError
}

func (p *Process) ExeWithContext(ctx context.Context) (string, error) {
	exe, err := p.fillFromPathAOutWithContext(ctx)
	if os.IsNotExist(err) {
		exe, err = p.fillFromExecnameWithContext(ctx)
	}
	return exe, err
}

func (p *Process) CmdlineWithContext(ctx context.Context) (string, error) {
	cmdline, err := p.fillFromCmdlineWithContext(ctx)
	if os.IsNotExist(err) {
		// No /proc/<pid>/cmdline: fall back to pr_psargs, the first PRARGSZ-1 bytes.
		ps, perr := p.readPsinfo(ctx)
		if perr != nil {
			return "", perr
		}
		return ps.psargs, nil
	}
	return cmdline, err
}

func (p *Process) CmdlineSliceWithContext(ctx context.Context) ([]string, error) {
	return p.fillSliceFromCmdlineWithContext(ctx)
}

func (p *Process) createTimeWithContext(ctx context.Context) (int64, error) {
	ps, err := p.readPsinfo(ctx)
	if err != nil {
		return 0, err
	}
	return ps.createTimeMs(), nil
}

func (p *Process) CwdWithContext(ctx context.Context) (string, error) {
	return p.fillFromPathCwdWithContext(ctx)
}

func (p *Process) StatusWithContext(ctx context.Context) ([]string, error) {
	ps, err := p.readPsinfo(ctx)
	if err != nil {
		return []string{""}, err
	}
	return []string{sunosStatus(ps.sname)}, nil
}

func (*Process) ForegroundWithContext(_ context.Context) (bool, error) {
	return false, common.ErrNotImplementedError
}

// UidsWithContext returns the real and effective user IDs. The saved ID is in
// /proc/<pid>/cred, which only the owner can read.
func (p *Process) UidsWithContext(ctx context.Context) ([]uint32, error) {
	ps, err := p.readPsinfo(ctx)
	if err != nil {
		return nil, err
	}
	return []uint32{ps.uid, ps.euid}, nil
}

// GidsWithContext returns the real and effective group IDs.
func (p *Process) GidsWithContext(ctx context.Context) ([]uint32, error) {
	ps, err := p.readPsinfo(ctx)
	if err != nil {
		return nil, err
	}
	return []uint32{ps.gid, ps.egid}, nil
}

func (*Process) GroupsWithContext(_ context.Context) ([]uint32, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) TerminalWithContext(_ context.Context) (string, error) {
	return "", common.ErrNotImplementedError
}

func (*Process) NiceWithContext(_ context.Context) (int32, error) {
	return 0, common.ErrNotImplementedError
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

// IOCountersWithContext returns the block input and output operations. prusage_t counts no
// bytes per direction (pr_ioch is reads and writes together), so the byte counts stay 0.
func (p *Process) IOCountersWithContext(ctx context.Context) (*IOCountersStat, error) {
	u, err := p.readUsage(ctx)
	if err != nil {
		return nil, err
	}
	return &IOCountersStat{ReadCount: u.inblk, WriteCount: u.oublk}, nil
}

func (p *Process) NumCtxSwitchesWithContext(ctx context.Context) (*NumCtxSwitchesStat, error) {
	u, err := p.readUsage(ctx)
	if err != nil {
		return nil, err
	}
	return &NumCtxSwitchesStat{Voluntary: int64(u.vctx), Involuntary: int64(u.ictx)}, nil
}

func (p *Process) NumFDsWithContext(ctx context.Context) (int32, error) {
	_, fnames, err := p.fillFromfdListWithContext(ctx)
	return int32(len(fnames)), err
}

func (p *Process) NumThreadsWithContext(ctx context.Context) (int32, error) {
	ps, err := p.readPsinfo(ctx)
	if err != nil {
		return 0, err
	}
	return ps.nlwp, nil
}

func (*Process) ThreadsWithContext(_ context.Context) (map[int32]*cpu.TimesStat, error) {
	return nil, common.ErrNotImplementedError
}

func (p *Process) TimesWithContext(ctx context.Context) (*cpu.TimesStat, error) {
	u, err := p.readUsage(ctx)
	if err != nil {
		return nil, err
	}
	return &cpu.TimesStat{CPU: "cpu", User: u.utime, System: u.stime}, nil
}

func (*Process) CPUAffinityWithContext(_ context.Context) ([]int32, error) {
	return nil, common.ErrNotImplementedError
}

func (p *Process) MemoryInfoWithContext(ctx context.Context) (*MemoryInfoStat, error) {
	ps, err := p.readPsinfo(ctx)
	if err != nil {
		return nil, err
	}
	return &MemoryInfoStat{RSS: ps.rssKB * 1024, VMS: ps.sizeKB * 1024}, nil
}

func (*Process) MemoryInfoExWithContext(_ context.Context) (*MemoryInfoExStat, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) SignalsPendingWithContext(_ context.Context) (SignalInfoStat, error) {
	return SignalInfoStat{}, common.ErrNotImplementedError
}

func (p *Process) PageFaultsWithContext(ctx context.Context) (*PageFaultsStat, error) {
	u, err := p.readUsage(ctx)
	if err != nil {
		return nil, err
	}
	return &PageFaultsStat{MinorFaults: u.minf, MajorFaults: u.majf}, nil
}

func (*Process) ChildrenWithContext(_ context.Context) ([]*Process, error) {
	return nil, common.ErrNotImplementedError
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

func (*Process) EnvironWithContext(_ context.Context) ([]string, error) {
	return nil, common.ErrNotImplementedError
}

/**
** Internal functions
**/

// readPsinfo reads /proc/<pid>/psinfo, which every user can read.
func (p *Process) readPsinfo(ctx context.Context) (sunosPsinfo, error) {
	b, err := os.ReadFile(common.HostProcWithContext(ctx, strconv.Itoa(int(p.Pid)), "psinfo"))
	if err != nil {
		return sunosPsinfo{}, err
	}
	return parseSunosPsinfo(b)
}

// readUsage reads /proc/<pid>/usage, which every user can read.
func (p *Process) readUsage(ctx context.Context) (sunosUsage, error) {
	b, err := os.ReadFile(common.HostProcWithContext(ctx, strconv.Itoa(int(p.Pid)), "usage"))
	if err != nil {
		return sunosUsage{}, err
	}
	return parseSunosUsage(b)
}

func (p *Process) fillFromfdListWithContext(ctx context.Context) (string, []string, error) {
	pid := p.Pid
	statPath := common.HostProcWithContext(ctx, strconv.Itoa(int(pid)), "fd")
	d, err := os.Open(statPath)
	if err != nil {
		return statPath, []string{}, err
	}
	defer d.Close()
	fnames, err := d.Readdirnames(-1)
	return statPath, fnames, err
}

func (p *Process) fillFromPathCwdWithContext(ctx context.Context) (string, error) {
	pid := p.Pid
	cwdPath := common.HostProcWithContext(ctx, strconv.Itoa(int(pid)), "path", "cwd")
	cwd, err := os.Readlink(cwdPath)
	if err != nil {
		return "", err
	}
	return cwd, nil
}

func (p *Process) fillFromPathAOutWithContext(ctx context.Context) (string, error) {
	pid := p.Pid
	cwdPath := common.HostProcWithContext(ctx, strconv.Itoa(int(pid)), "path", "a.out")
	exe, err := os.Readlink(cwdPath)
	if err != nil {
		return "", err
	}
	return exe, nil
}

func (p *Process) fillFromExecnameWithContext(ctx context.Context) (string, error) {
	pid := p.Pid
	execNamePath := common.HostProcWithContext(ctx, strconv.Itoa(int(pid)), "execname")
	exe, err := os.ReadFile(execNamePath)
	if err != nil {
		return "", err
	}
	return string(exe), nil
}

func (p *Process) fillFromCmdlineWithContext(ctx context.Context) (string, error) {
	pid := p.Pid
	cmdPath := common.HostProcWithContext(ctx, strconv.Itoa(int(pid)), "cmdline")
	cmdline, err := os.ReadFile(cmdPath)
	if err != nil {
		return "", err
	}
	ret := strings.FieldsFunc(string(cmdline), func(r rune) bool {
		return r == '\u0000'
	})

	return strings.Join(ret, " "), nil
}

func (p *Process) fillSliceFromCmdlineWithContext(ctx context.Context) ([]string, error) {
	pid := p.Pid
	cmdPath := common.HostProcWithContext(ctx, strconv.Itoa(int(pid)), "cmdline")
	cmdline, err := os.ReadFile(cmdPath)
	if err != nil {
		return nil, err
	}
	if len(cmdline) == 0 {
		return nil, nil
	}
	if cmdline[len(cmdline)-1] == 0 {
		cmdline = cmdline[:len(cmdline)-1]
	}
	parts := bytes.Split(cmdline, []byte{0})
	var strParts []string
	for _, p := range parts {
		strParts = append(strParts, string(p))
	}

	return strParts, nil
}

func readPidsFromDir(path string) ([]int32, error) {
	var ret []int32

	d, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer d.Close()

	fnames, err := d.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	for _, fname := range fnames {
		if !strictIntPtrn.MatchString(fname) {
			continue
		}
		pid, err := strconv.ParseInt(fname, 10, 32)
		if err != nil {
			// if not numeric name, just skip
			continue
		}
		ret = append(ret, int32(pid))
	}

	return ret, nil
}
