// SPDX-License-Identifier: BSD-3-Clause
package host

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The files in testdata/solaris are /etc/release and /etc/os-release of real hosts. A host without
// /etc/os-release has no os-release file there.
func TestSunOSPlatformVersion(t *testing.T) {
	cases := []struct{ host, platform, uname, want string }{
		{"solaris-11.4", "Solaris", "11.4.0.15.0", "11.4"},
		{"omnios-r151060", "OmniOS", "omnios-r151060-513bc64de92", "r151060"},
		{"openindiana-2026.10", "OpenIndiana", "illumos-c893fd03ad", "2026.10"},
		{"tribblix-m41.2", "Tribblix", "tribblix-m41.2", "m41.2"},
		{"smartos-global", "SmartOS", "joyent_20261207T202507Z", "20261207T202507Z"},
		// A zone's release file has no version, only the image's build host. The zone runs the
		// platform image that uname(2) names, as the global zone does.
		{"smartos-zone", "SmartOS", "joyent_20261207T202507Z", "20261207T202507Z"},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			dir := filepath.Join("testdata", "solaris", tc.host)
			release, err := os.ReadFile(filepath.Join(dir, "release"))
			require.NoError(t, err)
			osRelease, err := os.ReadFile(filepath.Join(dir, "os-release"))
			if err != nil {
				require.ErrorIs(t, err, os.ErrNotExist)
			}
			assert.Equal(t, tc.platform, sunosPlatform(string(release)))
			assert.Equal(t, tc.want, sunosPlatformVersion(tc.platform, string(release), string(osRelease), tc.uname))
		})
	}
}

func TestSunOSPlatformVersion_ReleaseFileOnly(t *testing.T) {
	cases := []struct{ name, release, uname, platform, want string }{
		{"Solaris without os-release", "                             Oracle Solaris 11.3 X86\n", "11.3", "Solaris", "11.3"},
		{"Solaris 10", "                   Oracle Solaris 10 1/13 s10x_u11wos_24a X86\n", "Generic_147148-26", "Solaris", "10"},
		{"OmniOS without os-release", "  OmniOS v11 r151060\n", "omnios-r151060-513bc64de92", "OmniOS", "r151060"},
		{"Tribblix without os-release", "Tribblix m41 update 2\n", "tribblix-m41.2", "Tribblix", "m41.2"},
		{"Tribblix without an update", "Tribblix m41\n", "tribblix-m41", "Tribblix", "m41"},
		{"unknown distribution", "Dyson 1.0\n", "dyson-1", "Dyson", "dyson-1"},
		{"unknown format", "OmniOS\n", "omnios-x", "OmniOS", "omnios-x"},
		{"empty file", "", "5.11-x", "", "5.11-x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.platform, sunosPlatform(tc.release))
			assert.Equal(t, tc.want, sunosPlatformVersion(tc.platform, tc.release, "", tc.uname))
		})
	}
}
