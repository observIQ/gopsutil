// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris

package host

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func HostIDWithContext(ctx context.Context) (string, error) {
	platform, _, err := parseReleaseFile()
	if err != nil {
		return "", err
	}

	if platform == "SmartOS" {
		// If everything works, use the current zone ID as the HostID if present.
		out, err := invoke.CommandWithContext(ctx, "zonename")
		if err == nil {
			sc := bufio.NewScanner(bytes.NewReader(out))
			for sc.Scan() {
				line := sc.Text()

				// If we're in the global zone, rely on the hostname.
				if line != "global" {
					return strings.TrimSpace(line), nil
				}
				hostname, err := os.Hostname()
				if err == nil {
					return hostname, nil
				}
			}
		}
	}

	// If HostID is still unknown, use hostid(1), which can lie to callers but at
	// this point there are no hardware facilities available.  This behavior
	// matches that of other supported OSes.
	out, err := invoke.CommandWithContext(ctx, "hostid")
	if err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			line := sc.Text()
			return strings.TrimSpace(line), nil
		}
	}

	return "", nil
}

// Count number of processes based on the number of entries in /proc
func numProcs(_ context.Context) (uint64, error) {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	return uint64(len(dirs)), nil
}

var kstatMatch = regexp.MustCompile(`(\S+)\s+(\S*)`)

func BootTimeWithContext(ctx context.Context) (uint64, error) {
	out, err := invoke.CommandWithContext(ctx, "kstat", "-p", "unix:0:system_misc:boot_time")
	if err != nil {
		return 0, err
	}

	kstats := kstatMatch.FindAllStringSubmatch(string(out), -1)
	if len(kstats) != 1 {
		return 0, fmt.Errorf("expected 1 kstat, found %d", len(kstats))
	}

	return strconv.ParseUint(kstats[0][2], 10, 64)
}

func UptimeWithContext(ctx context.Context) (uint64, error) {
	bootTime, err := BootTimeWithContext(ctx)
	if err != nil {
		return 0, err
	}
	return common.TimeSince(bootTime), nil
}

func UsersWithContext(_ context.Context) ([]UserStat, error) {
	return []UserStat{}, common.ErrNotImplementedError
}

func VirtualizationWithContext(_ context.Context) (string, string, error) {
	return "", "", common.ErrNotImplementedError
}

// parseReleaseFile returns the distribution name and the contents of /etc/release.
func parseReleaseFile() (platform, release string, err error) {
	b, err := os.ReadFile("/etc/release")
	if err != nil {
		return "", "", err
	}
	return sunosPlatform(string(b)), string(b), nil
}

// parseUnameOutput returns the sysname, release and version of uname(2)
func parseUnameOutput() (string, string, string, error) {
	var utsname unix.Utsname
	if err := unix.Uname(&utsname); err != nil {
		return "", "", "", err
	}

	return unix.ByteSliceToString(utsname.Sysname[:]),
		unix.ByteSliceToString(utsname.Release[:]),
		unix.ByteSliceToString(utsname.Version[:]),
		nil
}

func KernelVersionWithContext(_ context.Context) (string, error) {
	_, kernelVersion, _, err := parseUnameOutput()
	return kernelVersion, err
}

func PlatformInformationWithContext(_ context.Context) (string, string, string, error) {
	platform, release, err := parseReleaseFile()
	if err != nil {
		return "", "", "", err
	}

	platformFamily, _, unameVersion, err := parseUnameOutput()
	if err != nil {
		return "", "", "", err
	}

	// Not every distribution has /etc/os-release.
	osRelease, _ := os.ReadFile("/etc/os-release")

	return platform, platformFamily, sunosPlatformVersion(platform, release, string(osRelease), unameVersion), nil
}
