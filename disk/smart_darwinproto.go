// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"fmt"
	"os"
)

// macOS reaches SMART through IOKit CFPlugIn interfaces, not pass-through:
// IOATASMARTInterface (ATASMARTLib.h, internal SATA disks) and
// IONVMeSMARTInterface (NVMeSMARTLibExternal.h, NVMe including Apple
// fabric SSDs). Both are COM-style objects: a pointer to a pointer to a
// table of function pointers that starts with IUNKNOWN_C_GUTS. This file
// maps the allowed commands to table slots, so the mapping is tested on
// every platform.

var (
	// kIOCFPlugInInterfaceID, IOCFPlugIn.h.
	darwinCFPlugInInterfaceID = [16]byte{0xC2, 0x44, 0xE8, 0x58, 0x10, 0x9C, 0x11, 0xD4, 0x91, 0xD4, 0x00, 0x50, 0xE4, 0xC6, 0x42, 0x6F}
	// kIOATASMARTUserClientTypeID and kIOATASMARTInterfaceID, ATASMARTLib.h.
	darwinATASMARTUserClientTypeID = [16]byte{0x24, 0x51, 0x4B, 0x7A, 0x28, 0x04, 0x11, 0xD6, 0x8A, 0x02, 0x00, 0x30, 0x65, 0x70, 0x48, 0x66}
	darwinATASMARTInterfaceID      = [16]byte{0x08, 0xAB, 0xE2, 0x1C, 0x20, 0xD4, 0x11, 0xD6, 0x8D, 0xF6, 0x00, 0x03, 0x93, 0x5A, 0x76, 0xB2}
	// kIONVMeSMARTUserClientTypeID and kIONVMeSMARTInterfaceID,
	// NVMeSMARTLibExternal.h.
	darwinNVMeSMARTUserClientTypeID = [16]byte{0xAA, 0x0F, 0xA6, 0xF9, 0xC2, 0xD6, 0x45, 0x7F, 0xB1, 0x0B, 0x59, 0xA1, 0x32, 0x53, 0x29, 0x2F}
	darwinNVMeSMARTInterfaceID      = [16]byte{0xCC, 0xD1, 0xDB, 0x19, 0xFD, 0x9A, 0x4D, 0xAF, 0xBF, 0x95, 0x12, 0x45, 0x4B, 0x23, 0x0A, 0xB6}
)

// Function table slots, in pointers. Slots 0-3 are IUNKNOWN_C_GUTS
// (_reserved, QueryInterface, AddRef, Release); slot 4 holds the UInt16
// version and revision.
const (
	darwinSlotQueryInterface = 1
	darwinSlotRelease        = 3

	darwinNVMeSlotGetIdentifyData = 6
	darwinNVMeSlotGetLogPage      = 9

	darwinATASlotReturnStatus    = 7
	darwinATASlotReadData        = 9
	darwinATASlotReadThresholds  = 11
	darwinATASlotReadLogAtAddr   = 13
	darwinATASlotGetIdentifyData = 15
)

// darwinUUIDHalves splits CFUUIDBytes, a 16-byte struct passed by value in
// two integer registers on amd64 and arm64, into those two registers.
func darwinUUIDHalves(u [16]byte) (uint64, uint64) {
	return binary.LittleEndian.Uint64(u[:8]), binary.LittleEndian.Uint64(u[8:])
}

// darwinNVMeOp is one IONVMeSMARTInterface call: GetIdentifyData(buf, a)
// or GetLogPage(buf, a, b).
type darwinNVMeOp struct{ slot, a, b uint32 }

func darwinNVMeOpFor(c nvmeAdminCommand) (darwinNVMeOp, error) {
	if err := c.checkAllowed(); err != nil {
		return darwinNVMeOp{}, err
	}
	if c.Opcode == nvmeAdminIdentify {
		return darwinNVMeOp{slot: darwinNVMeSlotGetIdentifyData, a: c.NSID}, nil
	}
	// GetLogPage takes the zero-based dword count, as NUMDL is.
	return darwinNVMeOp{slot: darwinNVMeSlotGetLogPage, a: c.CDW10 & 0xFF, b: c.CDW10 >> 16}, nil
}

// darwinATAOp is one IOATASMARTInterface call. status marks
// SMARTReturnStatus, which returns a Boolean instead of registers.
type darwinATAOp struct {
	slot, addr, size uint32
	status           bool
}

func darwinATAOpFor(c ataCommand) (darwinATAOp, error) {
	if err := c.checkAllowed(); err != nil {
		return darwinATAOp{}, err
	}
	switch c.Command {
	case ataCmdCodeIdentify:
		return darwinATAOp{slot: darwinATASlotGetIdentifyData, size: 512}, nil
	case ataCmdCodeSMART:
		switch c.Features {
		case ataSMARTReturnStatus:
			return darwinATAOp{slot: darwinATASlotReturnStatus, status: true}, nil
		case ataSMARTReadData:
			return darwinATAOp{slot: darwinATASlotReadData}, nil
		case ataSMARTReadThresholds:
			return darwinATAOp{slot: darwinATASlotReadThresholds}, nil
		case ataSMARTReadLog:
			return darwinATAOp{slot: darwinATASlotReadLogAtAddr, addr: uint32(c.LBA & 0xFF), size: 512 * uint32(c.Count)}, nil
		}
	}
	return darwinATAOp{}, fmt.Errorf("ATA command %02Xh through IOATASMARTInterface: %w", c.Command, ErrSMARTNotSupported)
}

// darwinStatusRegs turns the exceededCondition of SMARTReturnStatus into
// the LBA Mid/High registers SMART RETURN STATUS leaves.
func darwinStatusRegs(failing bool) ataRegisters {
	if failing {
		return ataRegisters{LBA: 0x2CF400}
	}
	return ataRegisters{LBA: ataSMARTSignature}
}

const (
	darwinIOReturnNotPrivileged = -536870207 // kIOReturnNotPrivileged E00002C1h
	darwinIOReturnUnsupported   = -536870201 // kIOReturnUnsupported E00002C7h
)

func darwinIOReturnErr(r int32) error {
	switch r {
	case 0:
		return nil
	case darwinIOReturnUnsupported:
		return fmt.Errorf("%w (IOReturn E00002C7h)", ErrSMARTNotSupported)
	case darwinIOReturnNotPrivileged:
		return fmt.Errorf("IOReturn E00002C1h: %w", os.ErrPermission)
	}
	return fmt.Errorf("IOReturn %08Xh", uint32(r))
}
