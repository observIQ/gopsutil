// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package host

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDragonFlyInfo(t *testing.T) {
	tv, err := unix.SysctlTimeval("kern.boottime")
	require.NoError(t, err)
	release, err := unix.Sysctl("kern.osrelease")
	require.NoError(t, err)
	var uts unix.Utsname
	require.NoError(t, unix.Uname(&uts))

	boot, err := BootTime()
	require.NoError(t, err)
	assert.Equal(t, uint64(tv.Sec), boot)

	up, err := Uptime()
	require.NoError(t, err)
	assert.InDelta(t, time.Since(time.Unix(tv.Sec, 0)).Seconds(), float64(up), 2)

	info, err := Info()
	require.NoError(t, err)
	assert.Equal(t, "dragonfly", info.Platform)
	assert.Equal(t, strings.ToLower(release), info.PlatformVersion)
	assert.Equal(t, strings.ToLower(release), info.KernelVersion)
	assert.Equal(t, unix.ByteSliceToString(uts.Machine[:]), info.KernelArch)
	assert.Equal(t, boot, info.BootTime)
}
