// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || openbsd || netbsd || dragonfly

package load

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMiscWithoutPs checks that Misc does not run ps: with no ps in PATH it
// must still report this thread, which is running while it reads the count.
func TestMiscWithoutPs(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	m, err := Misc()
	require.NoError(t, err)
	assert.Positive(t, m.ProcsRunning)
	assert.GreaterOrEqual(t, m.ProcsBlocked, 0)
}
