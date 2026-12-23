// SPDX-License-Identifier: BSD-3-Clause
//go:build aix

package nfs

import "context"

// statsWithContext returns NFS statistics parsed from the nfsstat command.
func statsWithContext(ctx context.Context) (*StatsStat, error) {
	// Without -4, nfsstat leaves NFSv4 out, even from the server's call count.
	output, err := invoke.CommandWithContext(ctx, "nfsstat", "-4")
	if err != nil {
		output, err = invoke.CommandWithContext(ctx, "nfsstat")
	}
	if err != nil {
		return nil, err
	}

	stats := newStats()
	parseNfsstat(string(output), stats)
	return availableStats(stats)
}
