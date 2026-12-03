// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"bytes"
	"encoding/xml"
	"fmt"
)

// geomMesh is the part of FreeBSD's kern.geom.confxml that holds disk idents:
// each DISK class geom has a provider whose config carries <ident>.
type geomMesh struct {
	Classes []struct {
		Name  string `xml:"name"`
		Geoms []struct {
			Name      string `xml:"name"`
			Providers []struct {
				Config struct {
					Ident string `xml:"ident"`
				} `xml:"config"`
			} `xml:"provider"`
		} `xml:"geom"`
	} `xml:"class"`
}

// geomDiskIdent returns the ident of the DISK geom called name in a
// kern.geom.confxml document, the value geom disk list prints as "ident:".
// It is an error if there is no such disk.
func geomDiskIdent(confxml []byte, name string) (string, error) {
	var mesh geomMesh
	if err := xml.Unmarshal(bytes.TrimRight(confxml, "\x00"), &mesh); err != nil {
		return "", fmt.Errorf("kern.geom.confxml: %w", err)
	}
	for _, c := range mesh.Classes {
		if c.Name != "DISK" {
			continue
		}
		for _, g := range c.Geoms {
			if g.Name != name || len(g.Providers) == 0 {
				continue
			}
			ident := g.Providers[0].Config.Ident
			if ident == "(null)" {
				ident = ""
			}
			return ident, nil
		}
	}
	return "", fmt.Errorf("no disk named %q", name)
}
