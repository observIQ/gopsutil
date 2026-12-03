// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package load

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func fakeSysctlUvmexp(t *testing.T, u *unix.Uvmexp, err error) {
	t.Helper()
	orig := sysctlUvmexp
	t.Cleanup(func() { sysctlUvmexp = orig })
	sysctlUvmexp = func(string) (*unix.Uvmexp, error) { return u, err }
}

func TestProcsCreatedNetBSD(t *testing.T) {
	// forks counts every fork; forks_ppwait (vfork) and forks_sharevm are subsets of it.
	fakeSysctlUvmexp(t, &unix.Uvmexp{Forks: 4321, Forks_ppwait: 100, Forks_sharevm: 100}, nil)
	got, err := procsCreated()
	require.NoError(t, err)
	assert.Equal(t, 4321, got)
}

func TestProcsCreatedNetBSDError(t *testing.T) {
	fakeSysctlUvmexp(t, nil, errors.New("boom"))
	_, err := procsCreated()
	require.Error(t, err)
}
