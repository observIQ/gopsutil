// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNVMeCommandBuilders(t *testing.T) {
	id := nvmeCmdIdentifyController()
	assert.Equal(t, nvmeAdminCommand{Opcode: 0x06, NSID: 0, CDW10: 0x01}, id)

	// CDW10: LID 02h in bits 7:0, RAE in bit 15, NUMDL 127 (512 bytes,
	// 0-based dwords) in bits 31:16.
	h := nvmeCmdGetHealthLog()
	assert.Equal(t, nvmeAdminCommand{Opcode: 0x02, NSID: 0xFFFFFFFF, CDW10: 0x007F8002}, h)
	assert.NotZero(t, h.CDW10&(1<<15), "RAE must be set")
}

func TestNVMeCommandAllowlist(t *testing.T) {
	require.NoError(t, nvmeCmdIdentifyController().checkAllowed())
	require.NoError(t, nvmeCmdGetHealthLog().checkAllowed())
	denied := []nvmeAdminCommand{
		{Opcode: 0x02, NSID: 0xFFFFFFFF, CDW10: 0x007F0002}, // health log without RAE
		{Opcode: 0x02, NSID: 0xFFFFFFFF, CDW10: 0x007F8001}, // error log
		{Opcode: 0x02, NSID: 0xFFFFFFFF, CDW10: 0x007F8006}, // self-test log
		{Opcode: 0x06, CDW10: 0x00},                         // identify namespace
		{Opcode: 0x09},                                      // set features
		{Opcode: 0x0A},                                      // get features
		{Opcode: 0x14},                                      // device self-test
		{Opcode: 0x80},                                      // format NVM
		{Opcode: 0x10},                                      // firmware commit
	}
	for _, c := range denied {
		require.Error(t, c.checkAllowed(), "%+v", c)
	}
}

func TestParseNVMeSMARTLog(t *testing.T) {
	l, err := parseNVMeSMARTLog(buildNVMeHealth(0x05, 323, 0))
	require.NoError(t, err)
	assert.Equal(t, NVMeSMARTLog{
		CriticalWarning:                 0x05,
		CompositeTemperatureKelvin:      323,
		AvailableSpare:                  97,
		AvailableSpareThreshold:         10,
		PercentageUsed:                  3,
		DataUnitsRead:                   Uint128{Lo: 1000},
		DataUnitsWritten:                Uint128{Lo: 2000},
		HostReadCommands:                Uint128{Lo: 3000},
		HostWriteCommands:               Uint128{Lo: 4000},
		ControllerBusyTimeMinutes:       Uint128{Lo: 50},
		PowerCycles:                     Uint128{Lo: 60},
		PowerOnHours:                    Uint128{Lo: 70},
		UnsafeShutdowns:                 Uint128{Lo: 8},
		MediaErrors:                     Uint128{Lo: 9},
		ErrorLogEntries:                 Uint128{Lo: 11},
		WarningTemperatureTimeMinutes:   12,
		CriticalTemperatureTimeMinutes:  13,
		TemperatureSensorsKelvin:        [8]uint16{300, 301, 302, 303, 304, 305, 306, 307},
		ThermalMgmtTemp1TransitionCount: 14,
		ThermalMgmtTemp2TransitionCount: 15,
		ThermalMgmtTemp1TotalSeconds:    16,
		ThermalMgmtTemp2TotalSeconds:    17,
	}, l)

	l, err = parseNVMeSMARTLog(buildNVMeHealth(0, 0, 1))
	require.NoError(t, err)
	assert.Equal(t, Uint128{Lo: 1000, Hi: 1}, l.DataUnitsRead)
	assert.Equal(t, ^uint64(0), l.DataUnitsRead.Saturated())
	assert.Equal(t, uint64(2000), l.DataUnitsWritten.Saturated())

	_, err = parseNVMeSMARTLog(make([]byte, 511))
	require.Error(t, err)
}

func TestParseNVMeIdentifyController(t *testing.T) {
	m, s, f, err := parseNVMeIdentifyController(buildNVMeIdentifyController("nvme_card-pd", "nvme_card-pd", "2"))
	require.NoError(t, err)
	assert.Equal(t, "nvme_card-pd", m)
	assert.Equal(t, "nvme_card-pd", s)
	assert.Equal(t, "2", f)

	b := buildNVMeIdentifyController("QEMU NVMe Ctrl", "deadbeef", "9.2.0")
	b[24+14] = 0 // NUL instead of space padding
	m, _, _, err = parseNVMeIdentifyController(b)
	require.NoError(t, err)
	assert.Equal(t, "QEMU NVMe Ctrl", m)

	_, _, _, err = parseNVMeIdentifyController(make([]byte, 71))
	require.Error(t, err)
}

func TestReadNVMe(t *testing.T) {
	f := &fakeNVMe{
		identify: buildNVMeIdentifyController("QEMU NVMe Ctrl", "deadbeef", "9.2.0"),
		health:   buildNVMeHealth(0, 323, 0),
	}
	r, err := readNVMe(context.Background(), f, smartOptions{})
	require.NoError(t, err)
	assert.Empty(t, f.disallowed)
	assert.Equal(t, SMARTProtocolNVMe, r.Protocol)
	assert.Equal(t, "QEMU NVMe Ctrl", r.Model)
	assert.Equal(t, "deadbeef", r.SerialNumber)
	assert.Equal(t, "9.2.0", r.FirmwareRevision)
	assert.Equal(t, uint16(323), r.NVMe.CompositeTemperatureKelvin)

	t.Run("identify optional", func(t *testing.T) {
		f := &fakeNVMe{identifyErr: errFake, health: buildNVMeHealth(0, 323, 0)}
		r, err := readNVMe(context.Background(), f, smartOptions{})
		require.NoError(t, err)
		assert.Empty(t, r.Model)
		assert.Equal(t, uint16(323), r.NVMe.CompositeTemperatureKelvin)
	})
	t.Run("health log required", func(t *testing.T) {
		f := &fakeNVMe{identify: buildNVMeIdentifyController("m", "s", "f"), healthErr: errFake}
		_, err := readNVMe(context.Background(), f, smartOptions{})
		require.ErrorIs(t, err, errFake)
	})
}

func TestNVMeStatusErr(t *testing.T) {
	require.NoError(t, nvmeStatusErr(0))
	require.ErrorIs(t, nvmeStatusErr(0x0001), ErrSMARTNotSupported, "invalid opcode")
	require.ErrorIs(t, nvmeStatusErr(0x4002), ErrSMARTNotSupported, "invalid field, DNR set")
	err := nvmeStatusErr(0x0281) // SCT 2 media error
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSMARTNotSupported)
}
