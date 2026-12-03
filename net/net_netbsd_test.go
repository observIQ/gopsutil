// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package net

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Dropout comes from net.interfaces.<name>.sndq.drops, a node the kernel
// creates per interface. lo0 always has one.
func TestSendQueueDrops(t *testing.T) {
	_, err := sendQueueDrops("lo0")
	require.NoError(t, err)
	_, err = sendQueueDrops("nosuchif0")
	require.Error(t, err)
}
