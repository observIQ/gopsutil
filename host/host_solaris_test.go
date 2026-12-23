// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris

package host

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlatformInformationRelease(t *testing.T) {
	platform, family, version, err := PlatformInformation()
	require.NoError(t, err)
	t.Logf("platform=%q family=%q version=%q", platform, family, version)
	assert.NotEmpty(t, platform)
	assert.Equal(t, "SunOS", family)
	assert.NotEmpty(t, version)
	_, _, unameVersion, err := parseUnameOutput()
	require.NoError(t, err)
	assert.NotEqual(t, unameVersion, version, "the version is the distribution release, not uname -v")
}
