// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package host

import (
	"context"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
	"github.com/shirou/gopsutil/v4/process"
)

// HostIDWithContext is not implemented: DragonFly has no kern.hostuuid, and
// kenv has no smbios.system.uuid.
func HostIDWithContext(_ context.Context) (string, error) {
	return "", common.ErrNotImplementedError
}

func numProcs(ctx context.Context) (uint64, error) {
	procs, err := process.PidsWithContext(ctx)
	if err != nil {
		return 0, err
	}
	return uint64(len(procs)), nil
}

func PlatformInformationWithContext(_ context.Context) (string, string, string, error) {
	platform, err := unix.Sysctl("kern.ostype")
	if err != nil {
		return "", "", "", err
	}
	version, err := unix.Sysctl("kern.osrelease")
	if err != nil {
		return "", "", "", err
	}
	return strings.ToLower(platform), "", strings.ToLower(version), nil
}

func KernelVersionWithContext(ctx context.Context) (string, error) {
	_, _, version, err := PlatformInformationWithContext(ctx)
	return version, err
}

func VirtualizationWithContext(_ context.Context) (string, string, error) {
	return "", "", common.ErrNotImplementedError
}

func UsersWithContext(_ context.Context) ([]UserStat, error) {
	return []UserStat{}, common.ErrNotImplementedError
}
