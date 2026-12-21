// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin

package disk

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSMARTDarwinHost(t *testing.T) {
	m, err := SMARTWithContext(context.Background())
	var w *Warnings
	if err != nil && !errors.As(err, &w) {
		t.Fatalf("unexpected error type %T: %v", err, err)
	}
	for k, s := range m {
		t.Logf("%s: %s", k, s)
		assert.NotEqual(t, SMARTHealth(""), s.Health)
		if s.Has(SMARTFieldTemperatureCelsius) {
			assert.True(t, s.TemperatureCelsius > -40 && s.TemperatureCelsius < 150, k)
		}
	}
	if w != nil {
		for _, e := range w.List {
			t.Logf("warning: %v", e)
		}
	}
	// Every disk IOCounters reports is a SMART result or a warning.
	io, err := IOCountersWithContext(context.Background())
	require.NoError(t, err)
	n := len(m)
	if w != nil {
		n += len(w.List)
	}
	assert.Len(t, io, n)
	for name := range io {
		_, ok := m[name]
		if !ok && w != nil {
			for _, e := range w.List {
				if strings.HasPrefix(e.Error(), name+" (") {
					ok = true
				}
			}
		}
		assert.True(t, ok, name)
	}
}
