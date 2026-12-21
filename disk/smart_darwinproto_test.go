// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// UUIDs from IOCFPlugIn.h and ATASMARTLib.h (Apple open source) and from
// smartmontools' os_darwin.h for the NVMe plug-in, whose header is not
// public.
func TestDarwinUUIDs(t *testing.T) {
	lo, hi := darwinUUIDHalves(darwinNVMeSMARTInterfaceID)
	assert.Equal(t, uint64(0xaf4d9afd19dbd1cc), lo)
	assert.Equal(t, uint64(0xb60a234b451295bf), hi)
	assert.Equal(t, [16]byte{0xC2, 0x44, 0xE8, 0x58, 0x10, 0x9C, 0x11, 0xD4, 0x91, 0xD4, 0x00, 0x50, 0xE4, 0xC6, 0x42, 0x6F}, darwinCFPlugInInterfaceID)
	assert.Equal(t, [16]byte{0x24, 0x51, 0x4B, 0x7A, 0x28, 0x04, 0x11, 0xD6, 0x8A, 0x02, 0x00, 0x30, 0x65, 0x70, 0x48, 0x66}, darwinATASMARTUserClientTypeID)
	assert.Equal(t, [16]byte{0x08, 0xAB, 0xE2, 0x1C, 0x20, 0xD4, 0x11, 0xD6, 0x8D, 0xF6, 0x00, 0x03, 0x93, 0x5A, 0x76, 0xB2}, darwinATASMARTInterfaceID)
	assert.Equal(t, [16]byte{0xAA, 0x0F, 0xA6, 0xF9, 0xC2, 0xD6, 0x45, 0x7F, 0xB1, 0x0B, 0x59, 0xA1, 0x32, 0x53, 0x29, 0x2F}, darwinNVMeSMARTUserClientTypeID)
}

func TestDarwinNVMeOp(t *testing.T) {
	op, err := darwinNVMeOpFor(nvmeCmdGetHealthLog())
	require.NoError(t, err)
	assert.Equal(t, darwinNVMeOp{slot: 9, a: 2, b: 127}, op, "GetLogPage(LID 2, 128 dwords zero-based)")
	op, err = darwinNVMeOpFor(nvmeCmdIdentifyController())
	require.NoError(t, err)
	assert.Equal(t, darwinNVMeOp{slot: 6, a: 0}, op, "GetIdentifyData(ns 0)")
	_, err = darwinNVMeOpFor(nvmeAdminCommand{Opcode: 0x80})
	require.ErrorIs(t, err, errSMARTCommandNotAllowed)
}

func TestDarwinATAOp(t *testing.T) {
	cases := []struct {
		cmd  ataCommand
		want darwinATAOp
	}{
		{ataCmdIdentify(), darwinATAOp{slot: 15, size: 512}},
		{ataCmdSMARTReturnStatus(), darwinATAOp{slot: 7, status: true}},
		{ataCmdSMARTReadData(), darwinATAOp{slot: 9}},
		{ataCmdSMARTReadThresholds(), darwinATAOp{slot: 11}},
		{ataCmdSMARTReadLog(2), darwinATAOp{slot: 13, addr: 4, size: 1024}},
	}
	for _, c := range cases {
		op, err := darwinATAOpFor(c.cmd)
		require.NoError(t, err)
		assert.Equal(t, c.want, op)
	}
	// IOATASMARTInterface has no CHECK POWER MODE and no READ LOG EXT.
	_, err := darwinATAOpFor(ataCmdCheckPowerMode())
	require.ErrorIs(t, err, ErrSMARTNotSupported)
	_, err = darwinATAOpFor(ataCmdReadLogExt(0))
	require.ErrorIs(t, err, ErrSMARTNotSupported)
	_, err = darwinATAOpFor(ataCommand{Command: 0xCA})
	require.ErrorIs(t, err, errSMARTCommandNotAllowed)

	assert.Equal(t, SMARTHealthPassed, ataReturnStatus(darwinStatusRegs(false)))
	assert.Equal(t, SMARTHealthFailed, ataReturnStatus(darwinStatusRegs(true)))
}

func TestDarwinIOReturn(t *testing.T) {
	require.NoError(t, darwinIOReturnErr(0))
	require.ErrorIs(t, darwinIOReturnErr(-536870201), ErrSMARTNotSupported) // kIOReturnUnsupported E00002C7h
	require.ErrorIs(t, darwinIOReturnErr(-536870207), os.ErrPermission)     // kIOReturnNotPrivileged E00002C1h
	err := darwinIOReturnErr(-536870203)                                    // kIOReturnExclusiveAccess E00002C5h
	require.Error(t, err)
	assert.Contains(t, err.Error(), "E00002C5")
}
