// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package load

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fakeSysctlUint32(t *testing.T, values map[string]uint32) {
	t.Helper()
	orig := sysctlUint32
	t.Cleanup(func() { sysctlUint32 = orig })
	sysctlUint32 = func(name string) (uint32, error) {
		v, ok := values[name]
		if !ok {
			return 0, errors.New("no such sysctl: " + name)
		}
		return v, nil
	}
}

func TestProcsCreatedFreeBSD(t *testing.T) {
	fakeSysctlUint32(t, map[string]uint32{
		"vm.stats.vm.v_forks":    1200,
		"vm.stats.vm.v_vforks":   300,
		"vm.stats.vm.v_rforks":   7,
		"vm.stats.vm.v_kthreads": 50,
	})
	got, err := procsCreated()
	require.NoError(t, err)
	assert.Equal(t, 1200+300+7, got)
}

func TestProcsCreatedFreeBSDError(t *testing.T) {
	fakeSysctlUint32(t, map[string]uint32{"vm.stats.vm.v_forks": 1})
	_, err := procsCreated()
	require.Error(t, err)
}
