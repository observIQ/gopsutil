// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The expected idents are what geom disk list printed on each host when the
// fixture was captured. GCP's SCSI persistent disks have an empty ident.
func TestGeomDiskIdentFixtures(t *testing.T) {
	for _, tc := range []struct {
		dir, disk, ident string
	}{
		{"14.5-amd64", "da0", ""},
		{"15.1-amd64", "da0", ""},
		{"15.1-arm64", "nda0", "nvme_card-pd"},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("testdata", "freebsd", tc.dir, "kern.geom.confxml"))
			require.NoError(t, err)
			got, err := geomDiskIdent(b, tc.disk)
			require.NoError(t, err)
			assert.Equal(t, tc.ident, got)

			// Partitions and swap are geoms too, but not DISK geoms.
			_, err = geomDiskIdent(b, tc.disk+"p1")
			require.Error(t, err)
			_, err = geomDiskIdent(b, "swap")
			assert.Error(t, err)
		})
	}
}

func TestGeomDiskIdent(t *testing.T) {
	const confxml = `<mesh>
  <class id="0x1"><name>PART</name>
    <geom id="0x2"><class ref="0x1"/><name>ada0</name>
      <provider id="0x3"><name>ada0p1</name><config><ident>wrong</ident></config></provider>
    </geom>
  </class>
  <class id="0x4"><name>DISK</name>
    <geom id="0x5"><class ref="0x4"/><name>ada0</name><rank>1</rank>
      <provider id="0x6"><geom ref="0x5"/><mode>r1w1e2</mode><name>ada0</name>
        <config><fwheads>16</fwheads><ident>WD-WX&amp;1&lt;2</ident><lunid>50014ee</lunid></config>
      </provider>
    </geom>
    <geom id="0x7"><class ref="0x4"/><name>cd0</name>
      <provider id="0x8"><name>cd0</name><config><ident>(null)</ident></config></provider>
    </geom>
  </class>
</mesh>` + "\x00"

	got, err := geomDiskIdent([]byte(confxml), "ada0")
	require.NoError(t, err)
	assert.Equal(t, "WD-WX&1<2", got)

	got, err = geomDiskIdent([]byte(confxml), "cd0")
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = geomDiskIdent([]byte(confxml), "ada0p1")
	require.Error(t, err)
	_, err = geomDiskIdent([]byte("<mesh"), "ada0")
	require.Error(t, err)
}
