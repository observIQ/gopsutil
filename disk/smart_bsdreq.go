// SPDX-License-Identifier: BSD-3-Clause
//go:build (netbsd && amd64) || (openbsd && amd64)

package disk

import (
	"context"
	"runtime"
	"time"
)

// nbsdATA sends ATA commands with ATAIOCCOMMAND to a wd(4) raw partition.
type nbsdATA struct {
	fd      int
	timeout time.Duration
}

func (d nbsdATA) execATA(_ context.Context, cmd ataCommand, data []byte) (ataRegisters, error) {
	var pin runtime.Pinner
	defer pin.Unpin()
	b, err := nbsdEncodeAtareq(cmd, bsdDataAddr(&pin, data), len(data), uint32(d.timeout.Milliseconds()))
	if err != nil {
		return ataRegisters{}, err
	}
	if err := bsdIoctl(d.fd, nbsdATAIOCCommand, b); err != nil {
		return ataRegisters{}, err
	}
	return nbsdDecodeAtareq(b, cmd.Command)
}

// bsdSCSI sends CDBs with SCIOCCOMMAND to an sd(4) raw partition.
type bsdSCSI struct {
	fd      int
	timeout time.Duration
}

func (d bsdSCSI) execSCSI(_ context.Context, cdb, data []byte) (scsiResult, error) {
	if err := checkSCSICDBAllowed(cdb); err != nil {
		return scsiResult{}, err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	b := bsdEncodeScsireq(cdb, bsdDataAddr(&pin, data), len(data), uint32(d.timeout.Milliseconds()))
	if err := bsdIoctl(d.fd, bsdSCIOCCommand, b); err != nil {
		return scsiResult{}, err
	}
	return bsdDecodeScsireq(b)
}
