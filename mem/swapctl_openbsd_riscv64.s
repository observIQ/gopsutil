// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && riscv64

#include "textflag.h"

// Trampoline to libc swapctl, as golang.org/x/sys/unix generates them.
TEXT libc_swapctl_trampoline<>(SB),NOSPLIT,$0-0
	JMP	libc_swapctl(SB)
GLOBL	·libcSwapctlTrampolineAddr(SB), RODATA, $8
DATA	·libcSwapctlTrampolineAddr(SB)/8, $libc_swapctl_trampoline<>(SB)
