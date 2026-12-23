// SPDX-License-Identifier: BSD-3-Clause
//go:build aix

package mem

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lsps -a marks each paging space as active or not. Only the active ones are swap devices.
func TestSwapDevicesAreActive(t *testing.T) {
	out, err := exec.CommandContext(context.Background(), "/usr/sbin/lsps", "-a").Output()
	require.NoError(t, err)
	var want []string
	for _, line := range strings.Split(string(out), "\n") {
		// Page Space, Physical Volume, Volume Group, Size, %Used, Active, Auto, Type, Chksum
		if f := strings.Fields(line); len(f) >= 7 && f[5] == "yes" {
			want = append(want, f[0])
		}
	}

	devs, err := SwapDevicesWithContext(context.Background())
	require.NoError(t, err)
	var got []string
	for _, d := range devs {
		got = append(got, d.Name)
	}
	assert.ElementsMatch(t, want, got)
}
