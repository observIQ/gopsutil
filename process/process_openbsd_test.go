// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && !ppc64

package process

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// The first kinfo_proc read on a goroutine must not come back empty.
func TestGetKProcFreshGoroutines(t *testing.T) {
	const n = 32
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			p := &Process{Pid: int32(os.Getpid())}
			_, err := p.getKProc()
			errs <- err
		}()
	}
	for i := 0; i < n; i++ {
		require.NoError(t, <-errs)
	}
}
