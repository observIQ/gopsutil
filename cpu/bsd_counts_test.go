// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly || netbsd || openbsd

package cpu

import (
	"os"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCountsPhysical(t *testing.T) {
	logical, err := Counts(true)
	require.NoError(t, err)
	physical, err := Counts(false)
	require.NoError(t, err)
	t.Logf("%s: logical %d, physical %d", runtime.GOOS, logical, physical)
	assert.LessOrEqual(t, physical, logical)

	// Set this where the number of cores is known.
	if want, err := strconv.Atoi(os.Getenv("WANT_CORES")); err == nil {
		assert.Equal(t, want, physical)
	}
}
