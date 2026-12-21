// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"encoding/binary"
	"fmt"
)

// NVMe admin command layer, written from NVM Express Base 2.x. Only
// Identify Controller and Get Log Page for the SMART / Health log are
// sent.

type nvmeAdminCommand struct {
	Opcode uint8
	NSID   uint32
	CDW10  uint32
	CDW11  uint32
	CDW12  uint32
	CDW13  uint32
	CDW14  uint32
	CDW15  uint32
}

// nvmeDevice runs one admin command that reads into data.
type nvmeDevice interface {
	execNVMeAdmin(ctx context.Context, cmd nvmeAdminCommand, data []byte) error
}

const (
	nvmeAdminGetLogPage = 0x02
	nvmeAdminIdentify   = 0x06

	nvmeCNSController = 0x01
	nvmeLogSMART      = 0x02
	nvmeNSIDAll       = 0xFFFFFFFF

	nvmeRAE = 1 << 15

	nvmeIdentifySize = 4096
	nvmeSMARTLogSize = 512
)

func nvmeCmdIdentifyController() nvmeAdminCommand {
	return nvmeAdminCommand{Opcode: nvmeAdminIdentify, CDW10: nvmeCNSController}
}

// nvmeCmdGetHealthLog reads the controller-wide SMART / Health log with
// RAE set, so a pending asynchronous event stays pending for the driver.
func nvmeCmdGetHealthLog() nvmeAdminCommand {
	numdl := uint32(nvmeSMARTLogSize/4 - 1)
	return nvmeAdminCommand{Opcode: nvmeAdminGetLogPage, NSID: nvmeNSIDAll, CDW10: nvmeLogSMART | nvmeRAE | numdl<<16}
}

// checkAllowed refuses every admin command outside the read-only list.
func (c nvmeAdminCommand) checkAllowed() error {
	ok := false
	switch c.Opcode {
	case nvmeAdminIdentify:
		ok = c.CDW10&0xFF == nvmeCNSController && c.NSID == 0
	case nvmeAdminGetLogPage:
		ok = c.CDW10&0xFF == nvmeLogSMART && c.CDW10&nvmeRAE != 0
	}
	if !ok {
		return fmt.Errorf("NVMe admin opcode %02Xh CDW10 %08Xh: %w", c.Opcode, c.CDW10, errSMARTCommandNotAllowed)
	}
	return nil
}

func parseNVMeIdentifyController(b []byte) (model, serial, firmware string, err error) {
	if len(b) < 72 {
		return "", "", "", fmt.Errorf("identify controller data: %d bytes, want at least 72", len(b))
	}
	return trimDeviceString(b[24:64]), trimDeviceString(b[4:24]), trimDeviceString(b[64:72]), nil
}

func parseNVMeSMARTLog(b []byte) (NVMeSMARTLog, error) {
	if len(b) < nvmeSMARTLogSize {
		return NVMeSMARTLog{}, fmt.Errorf("SMART / health log: %d bytes, want 512", len(b))
	}
	le := binary.LittleEndian
	u128 := func(off int) Uint128 { return Uint128{Lo: le.Uint64(b[off:]), Hi: le.Uint64(b[off+8:])} }
	l := NVMeSMARTLog{
		CriticalWarning:                 b[0],
		CompositeTemperatureKelvin:      le.Uint16(b[1:]),
		AvailableSpare:                  b[3],
		AvailableSpareThreshold:         b[4],
		PercentageUsed:                  b[5],
		EnduranceGroupCriticalWarning:   b[6],
		DataUnitsRead:                   u128(32),
		DataUnitsWritten:                u128(48),
		HostReadCommands:                u128(64),
		HostWriteCommands:               u128(80),
		ControllerBusyTimeMinutes:       u128(96),
		PowerCycles:                     u128(112),
		PowerOnHours:                    u128(128),
		UnsafeShutdowns:                 u128(144),
		MediaErrors:                     u128(160),
		ErrorLogEntries:                 u128(176),
		WarningTemperatureTimeMinutes:   le.Uint32(b[192:]),
		CriticalTemperatureTimeMinutes:  le.Uint32(b[196:]),
		ThermalMgmtTemp1TransitionCount: le.Uint32(b[216:]),
		ThermalMgmtTemp2TransitionCount: le.Uint32(b[220:]),
		ThermalMgmtTemp1TotalSeconds:    le.Uint32(b[224:]),
		ThermalMgmtTemp2TotalSeconds:    le.Uint32(b[228:]),
	}
	for i := range l.TemperatureSensorsKelvin {
		l.TemperatureSensorsKelvin[i] = le.Uint16(b[200+2*i:])
	}
	return l, nil
}

// readNVMe reads identity and the SMART / Health log of an NVMe
// controller. Identify is best effort; the health log is required.
func readNVMe(ctx context.Context, dev nvmeDevice, _ smartOptions) (SMARTRawStat, error) {
	r := SMARTRawStat{Protocol: SMARTProtocolNVMe}
	id := make([]byte, nvmeIdentifySize)
	if dev.execNVMeAdmin(ctx, nvmeCmdIdentifyController(), id) == nil {
		r.Model, r.SerialNumber, r.FirmwareRevision, _ = parseNVMeIdentifyController(id)
	}
	b := make([]byte, nvmeSMARTLogSize)
	if err := dev.execNVMeAdmin(ctx, nvmeCmdGetHealthLog(), b); err != nil {
		return r, fmt.Errorf("get log page 02h: %w", err)
	}
	l, err := parseNVMeSMARTLog(b)
	if err != nil {
		return r, err
	}
	r.NVMe = l
	return r, nil
}

// nvmeStatusErr maps an NVMe completion status (SCT in bits 10:8, SC in
// bits 7:0). Invalid opcode and invalid field mean "not supported".
func nvmeStatusErr(status uint32) error {
	if status == 0 {
		return nil
	}
	sct, sc := (status>>8)&0x7, status&0xFF
	if sct == 0 && (sc == 0x01 || sc == 0x02) {
		return fmt.Errorf("NVMe status %03Xh: %w", status&0x7FF, ErrSMARTNotSupported)
	}
	return fmt.Errorf("NVMe status %03Xh", status&0x7FF)
}
