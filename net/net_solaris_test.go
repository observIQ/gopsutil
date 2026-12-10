// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris

package net

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Connections report the platform's own AF_* and SOCK_* values.
func TestSunOSConnectionKindsUseSystemConstants(t *testing.T) {
	for kind, ks := range sunosConnectionKinds {
		for _, k := range ks {
			family, sockType := syscall.AF_INET, syscall.SOCK_STREAM
			if k.af == "inet6" {
				family = syscall.AF_INET6
			}
			if k.proto == "udp" {
				sockType = syscall.SOCK_DGRAM
			}
			assert.Equal(t, uint32(family), k.family, "%s %s/%s family", kind, k.af, k.proto)
			assert.Equal(t, uint32(sockType), k.sockType, "%s %s/%s type", kind, k.af, k.proto)
		}
	}
}
