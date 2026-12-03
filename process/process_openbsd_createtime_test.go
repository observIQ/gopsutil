// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && !ppc64

package process

import (
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateTimeOfChild(t *testing.T) {
	before := time.Now()
	cmd := exec.CommandContext(t.Context(), "sleep", "30")
	require.NoError(t, cmd.Start())
	after := time.Now()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	p, err := NewProcess(int32(cmd.Process.Pid))
	require.NoError(t, err)
	got, err := p.CreateTime()
	require.NoError(t, err)

	// The kernel stamps the start time at fork, between the two reads.
	// Allow a millisecond for rounding.
	assert.GreaterOrEqual(t, got, before.UnixMilli()-1)
	assert.LessOrEqual(t, got, after.UnixMilli()+1)
}
