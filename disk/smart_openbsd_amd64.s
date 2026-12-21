// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && amd64

#include "textflag.h"

// Trampoline to libc ioctl, as golang.org/x/sys/unix generates them.
TEXT libc_ioctl_trampoline<>(SB),NOSPLIT,$0-0
	JMP	libc_ioctl(SB)
GLOBL	·libcIoctlTrampolineAddr(SB), RODATA, $8
DATA	·libcIoctlTrampolineAddr(SB)/8, $libc_ioctl_trampoline<>(SB)
