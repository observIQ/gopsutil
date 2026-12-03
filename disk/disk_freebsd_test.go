// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package disk

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCountersFromDevstatInFlight(t *testing.T) {
	tests := []struct {
		name       string
		start, end uint32
		want       uint64
	}{
		{"idle", 500, 500, 0},
		{"three queued", 503, 500, 3},
		{"start counter wrapped", 2, 0xffffffff, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := countersFromDevstat(devstat{Start_count: tt.start, End_count: tt.end}, "ada0")
			assert.Equal(t, tt.want, got.IopsInProgress)
			assert.Equal(t, "ada0", got.Name)
		})
	}
}

// fakeSerialLookup counts geom calls per device and resets the cache.
func fakeSerialLookup(t *testing.T, serials map[string]string) map[string]int {
	t.Helper()
	orig := serialNumberLookup
	resetSerialCache()
	t.Cleanup(func() {
		serialNumberLookup = orig
		resetSerialCache()
	})
	var mu sync.Mutex
	calls := map[string]int{}
	serialNumberLookup = func(_ context.Context, name string) (string, error) {
		mu.Lock()
		calls[name]++
		mu.Unlock()
		s, ok := serials[name]
		if !ok {
			return "", errors.New("no geom disk: " + name)
		}
		return s, nil
	}
	return calls
}

func TestCachedSerialNumberLooksUpOnce(t *testing.T) {
	calls := fakeSerialLookup(t, map[string]string{"ada0": "S3Z1NB0K"})
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		assert.Equal(t, "S3Z1NB0K", cachedSerialNumber(ctx, "ada0"))
		assert.Empty(t, cachedSerialNumber(ctx, "pass0"))
	}
	assert.Equal(t, 1, calls["ada0"])
	assert.Equal(t, 1, calls["pass0"])
}

func TestPruneSerialCacheForgetsRemovedDevices(t *testing.T) {
	calls := fakeSerialLookup(t, map[string]string{"da1": "OLD"})
	ctx := context.Background()
	require.Equal(t, "OLD", cachedSerialNumber(ctx, "da1"))
	pruneSerialCache(map[string]struct{}{"da1": {}})
	require.Equal(t, "OLD", cachedSerialNumber(ctx, "da1"))
	require.Equal(t, 1, calls["da1"], "a device still present keeps its cached serial")

	// da1 is pulled, then a new disk shows up under the same name.
	pruneSerialCache(map[string]struct{}{"ada0": {}})
	serialNumberLookup = func(context.Context, string) (string, error) { calls["da1"]++; return "NEW", nil }
	assert.Equal(t, "NEW", cachedSerialNumber(ctx, "da1"))
	assert.Equal(t, 2, calls["da1"])
}

func TestCachedSerialNumberConcurrent(t *testing.T) {
	fakeSerialLookup(t, map[string]string{"ada0": "S3Z1NB0K"})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.Equal(t, "S3Z1NB0K", cachedSerialNumber(context.Background(), "ada0"))
		}()
	}
	wg.Wait()
}
