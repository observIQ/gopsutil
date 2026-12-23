// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package nfs

import (
	"context"
	"encoding/binary"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// nfssvc(2) flags. These two need no privilege.
	nfssvcGetStats  = 0x00400000
	nfssvcNewStruct = 0x20000000
	// nfsStatsVersion is the version of struct nfsstatsv1 to ask for. All
	// releases from 13.5 on have it.
	nfsStatsVersion = 2
	// nfsStatsSize is more than the kernel writes, 5272 bytes.
	nfsStatsSize = 16384
)

func statsWithContext(context.Context) (*StatsStat, error) {
	if !canCallNfssvc() {
		return nil, ErrNotAvailable
	}

	buf := make([]uint64, nfsStatsSize/8)
	*(*int32)(unsafe.Pointer(&buf[0])) = nfsStatsVersion
	_, _, errno := unix.Syscall(unix.SYS_NFSSVC, nfssvcGetStats|nfssvcNewStruct, uintptr(unsafe.Pointer(&buf[0])), 0)
	if errno != 0 {
		return nil, os.NewSyscallError("nfssvc", errno)
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), nfsStatsSize)

	stats, err := decodeFreeBSD(raw, binary.NativeEndian, int(unsafe.Alignof(struct{ v uint64 }{}.v)))
	if err != nil {
		return nil, err
	}
	// The server module has this, so it is missing on a client.
	if threads, err := unix.SysctlUint32("vfs.nfsd.threads"); err == nil {
		report(&stats.NFSServerStats, StatFieldThreads, uint64(threads))
	}
	return stats, nil
}

// canCallNfssvc reports whether the nfssvc system call exists for this process.
// If it does not, the kernel kills the caller with SIGSYS instead of returning
// an error.
func canCallNfssvc() bool {
	// A 64-bit kernel does not give nfssvc to 32-bit processes. Only such a
	// kernel has this sysctl.
	if unsafe.Sizeof(uintptr(0)) == 4 {
		if _, err := unix.SysctlUint32("kern.features.compat_freebsd_32bit"); err == nil {
			return false
		}
	}
	return moduleLoaded("nfssvc") && moduleLoaded("nfscommon")
}

func moduleLoaded(name string) bool {
	p, err := unix.BytePtrFromString(name)
	if err != nil {
		return false
	}
	_, _, errno := unix.Syscall(unix.SYS_MODFIND, uintptr(unsafe.Pointer(p)), 0, 0)
	return errno == 0
}
