// SPDX-License-Identifier: BSD-3-Clause

package load

import (
	"encoding/binary"
	"fmt"
)

// parseForkstat returns the number of processes created, from the raw bytes
// of OpenBSD's kern.forkstat sysctl. The struct starts with 32-bit fork and
// vfork counters; tfork and kernel thread counts are not processes.
func parseForkstat(b []byte, order binary.ByteOrder) (int, error) {
	if len(b) < 8 {
		return 0, fmt.Errorf("unexpected size: kern.forkstat, %d", len(b))
	}
	return int(order.Uint32(b[0:4])) + int(order.Uint32(b[4:8])), nil
}
