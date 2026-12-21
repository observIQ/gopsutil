// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSMARTOptionsFrom(t *testing.T) {
	o := smartOptionsFrom(context.Background())
	assert.Equal(t, smartOptions{skipStandby: true, timeout: defaultSMARTTimeout}, o)

	ctx := context.WithValue(context.Background(), SMARTSkipStandbyKey, false)
	ctx = context.WithValue(ctx, SMARTTimeoutKey, 1500*1000*1000)
	ctx = context.WithValue(ctx, SMARTAllowSATProbeKey, true)
	o = smartOptionsFrom(ctx)
	assert.False(t, o.skipStandby)
	assert.True(t, o.allowSATProbe)
	assert.Equal(t, defaultSMARTTimeout, o.timeout, "a non-Duration value is ignored")
}

func TestDecodeSMARTNVMe(t *testing.T) {
	l, err := parseNVMeSMARTLog(buildNVMeHealth(0, 323, 0))
	require.NoError(t, err)
	s := decodeSMART(SMARTRawStat{Name: "nvme0n1", Device: "/dev/nvme0", Protocol: SMARTProtocolNVMe, Model: "m", NVMe: l})
	assert.Equal(t, "nvme0n1", s.Name)
	assert.Equal(t, "/dev/nvme0", s.Device)
	assert.Equal(t, "m", s.Model)
	assert.Equal(t, SMARTHealthPassed, s.Health)
	assert.Empty(t, s.HealthReasons)
	assert.Equal(t, int64(50), s.TemperatureCelsius)
	assert.Equal(t, uint64(70), s.PowerOnHours)
	assert.Equal(t, uint64(60), s.PowerCycles)
	assert.Equal(t, uint64(3), s.PercentageUsed)
	assert.Equal(t, uint64(97), s.AvailableSparePercent)
	assert.Equal(t, uint64(10), s.AvailableSpareThreshold)
	assert.Equal(t, uint64(9), s.MediaErrors)
	assert.Equal(t, uint64(8), s.UnsafeShutdowns)
	assert.Equal(t, uint64(0), s.CriticalWarning)
	assert.Equal(t, uint64(11), s.ErrorLogEntries)
	assert.Equal(t, uint64(1000*512000), s.BytesRead)
	assert.Equal(t, uint64(2000*512000), s.BytesWritten)
	for _, f := range []SMARTField{
		SMARTFieldTemperatureCelsius, SMARTFieldPowerOnHours, SMARTFieldPowerCycles,
		SMARTFieldPercentageUsed, SMARTFieldAvailableSparePercent, SMARTFieldAvailableSpareThreshold,
		SMARTFieldMediaErrors, SMARTFieldUnsafeShutdowns, SMARTFieldCriticalWarning,
		SMARTFieldErrorLogEntries, SMARTFieldBytesRead, SMARTFieldBytesWritten,
	} {
		assert.True(t, s.Has(f), f)
	}
	assert.False(t, s.Has(SMARTFieldReallocatedSectors))
	assert.False(t, s.Has(SMARTFieldStartStopCycles))

	t.Run("kelvin 0 is not reported", func(t *testing.T) {
		l, _ := parseNVMeSMARTLog(buildNVMeHealth(0, 0, 0))
		s := decodeSMART(SMARTRawStat{Protocol: SMARTProtocolNVMe, NVMe: l})
		assert.False(t, s.Has(SMARTFieldTemperatureCelsius))
		assert.Zero(t, s.TemperatureCelsius)
	})
	t.Run("byte counters saturate", func(t *testing.T) {
		l, _ := parseNVMeSMARTLog(buildNVMeHealth(0, 300, 1))
		s := decodeSMART(SMARTRawStat{Protocol: SMARTProtocolNVMe, NVMe: l})
		assert.Equal(t, ^uint64(0), s.BytesRead)
		l.DataUnitsWritten = Uint128{Lo: ^uint64(0) / 1000}
		s = decodeSMART(SMARTRawStat{Protocol: SMARTProtocolNVMe, NVMe: l})
		assert.Equal(t, ^uint64(0), s.BytesWritten)
	})
	t.Run("critical warning bits", func(t *testing.T) {
		for bit := 0; bit < 6; bit++ {
			l, _ := parseNVMeSMARTLog(buildNVMeHealth(1<<bit, 300, 0))
			s := decodeSMART(SMARTRawStat{Protocol: SMARTProtocolNVMe, NVMe: l})
			assert.Equal(t, SMARTHealthFailed, s.Health, "bit %d", bit)
			require.Len(t, s.HealthReasons, 1)
			assert.Contains(t, s.HealthReasons[0], "nvme:")
			assert.Equal(t, uint64(1<<bit), s.CriticalWarning)
		}
		l, _ := parseNVMeSMARTLog(buildNVMeHealth(0x03, 300, 0))
		s := decodeSMART(SMARTRawStat{Protocol: SMARTProtocolNVMe, NVMe: l})
		assert.Len(t, s.HealthReasons, 2)
		l.CriticalWarning = 0x40 // bit 6 is outside 0-5 and ignored
		s = decodeSMART(SMARTRawStat{Protocol: SMARTProtocolNVMe, NVMe: l})
		assert.Equal(t, SMARTHealthPassed, s.Health)
		assert.Equal(t, uint64(0), s.CriticalWarning)
		l.EnduranceGroupCriticalWarning = 0x01
		s = decodeSMART(SMARTRawStat{Protocol: SMARTProtocolNVMe, NVMe: l})
		assert.Equal(t, SMARTHealthFailed, s.Health)
	})
	t.Run("percentage used of 255", func(t *testing.T) {
		l, _ := parseNVMeSMARTLog(buildNVMeHealth(0, 300, 0))
		l.PercentageUsed = 255
		s := decodeSMART(SMARTRawStat{Protocol: SMARTProtocolNVMe, NVMe: l})
		assert.Equal(t, uint64(255), s.PercentageUsed)
	})
}

func ataRaw(t *testing.T, attrs []fxAttr, th map[uint8]uint8, stats []ATADeviceStatistic, status SMARTHealth) SMARTRawStat {
	t.Helper()
	a, err := parseATASMARTData(buildATASMARTData(attrs))
	require.NoError(t, err)
	if th != nil {
		var order []uint8
		for id := range th {
			order = append(order, id)
		}
		require.NoError(t, applyATAThresholds(a, buildATAThresholds(th, order)))
	}
	return SMARTRawStat{
		Protocol: SMARTProtocolATA, Model: "QEMU HARDDISK",
		ATA: ATASMARTData{
			SMARTSupported: true, SMARTEnabled: true, ReturnStatus: status,
			LogicalSectorSize: 512, Attributes: a, DeviceStatistics: stats,
		},
	}
}

func TestDecodeSMARTATAFromAttributes(t *testing.T) {
	s := decodeSMART(ataRaw(t, fxAttrs, nil, nil, SMARTHealthPassed))
	assert.Equal(t, SMARTHealthPassed, s.Health)
	assert.Equal(t, uint64(12345), s.PowerOnHours)
	assert.Equal(t, uint64(42), s.PowerCycles)
	assert.Equal(t, int64(36), s.TemperatureCelsius, "low raw byte only")
	assert.Equal(t, uint64(0), s.ReallocatedSectors)
	assert.True(t, s.Has(SMARTFieldReallocatedSectors), "reported zero is reported")
	assert.Equal(t, uint64(2), s.PendingSectors)
	assert.Equal(t, uint64(3), s.UncorrectableSectors)
	assert.Equal(t, uint64(1), s.ReportedUncorrectable)
	assert.Equal(t, uint64(4), s.InterfaceCRCErrors)
	assert.False(t, s.Has(SMARTFieldPercentageUsed))
	assert.False(t, s.Has(SMARTFieldBytesRead))
	require.Len(t, s.ATAAttributes, len(fxAttrs))

	byID := map[uint8]ATASMARTDecodedAttribute{}
	for _, a := range s.ATAAttributes {
		byID[a.ID] = a
	}
	assert.Equal(t, "power_on_hours", byID[9].Name)
	assert.Equal(t, "hours", byID[9].Unit)
	assert.Equal(t, int64(12345), byID[9].Decoded)
	assert.Equal(t, "celsius", byID[194].Unit)
	assert.Equal(t, int64(36), byID[194].Decoded)
	assert.Equal(t, "count", byID[5].Unit)
	assert.Empty(t, byID[1].Unit, "read error rate is vendor encoded; not a Seagate drive")
	assert.Empty(t, byID[188].Unit, "command timeout raw is vendor packed")
	assert.True(t, byID[5].Prefailure)

	t.Run("temperature out of range is not reported", func(t *testing.T) {
		s := decodeSMART(ataRaw(t, []fxAttr{{id: 194, raw: 0xC8}}, nil, nil, SMARTHealthPassed))
		assert.False(t, s.Has(SMARTFieldTemperatureCelsius))
	})
	t.Run("190 is the temperature fallback", func(t *testing.T) {
		s := decodeSMART(ataRaw(t, []fxAttr{{id: 190, raw: 0x1C1C001F}}, nil, nil, SMARTHealthPassed))
		assert.Equal(t, int64(31), s.TemperatureCelsius)
	})
	t.Run("power on hours uses low 32 bits", func(t *testing.T) {
		s := decodeSMART(ataRaw(t, []fxAttr{{id: 9, raw: 0x0001_0000_0010}}, nil, nil, SMARTHealthPassed))
		assert.Equal(t, uint64(16), s.PowerOnHours)
	})
	t.Run("5 and 197 use low 16 bits", func(t *testing.T) {
		s := decodeSMART(ataRaw(t, []fxAttr{{id: 5, raw: 0x0005_0005}, {id: 197, raw: 0x0005_0005}}, nil, nil, SMARTHealthPassed))
		assert.Equal(t, uint64(5), s.ReallocatedSectors)
		assert.Equal(t, uint64(5), s.PendingSectors)
		for _, a := range s.ATAAttributes {
			assert.Equal(t, int64(5), a.Decoded, "attribute %d", a.ID)
			assert.Equal(t, "count", a.Unit, "attribute %d", a.ID)
			assert.Equal(t, uint64(0x0005_0005), a.Raw, "attribute %d", a.ID)
		}
	})
	t.Run("other counts keep low 32 bits", func(t *testing.T) {
		attrs := []fxAttr{}
		for _, id := range []uint8{4, 10, 12, 187, 196, 198, 199} {
			attrs = append(attrs, fxAttr{id: id, raw: 0x0001_0005_0005})
		}
		s := decodeSMART(ataRaw(t, attrs, nil, nil, SMARTHealthPassed))
		for _, a := range s.ATAAttributes {
			assert.Equal(t, int64(0x0005_0005), a.Decoded, "attribute %d", a.ID)
		}
		assert.Equal(t, uint64(0x0005_0005), s.PowerCycles)
		assert.Equal(t, uint64(0x0005_0005), s.ReportedUncorrectable)
		assert.Equal(t, uint64(0x0005_0005), s.UncorrectableSectors)
		assert.Equal(t, uint64(0x0005_0005), s.InterfaceCRCErrors)
	})
	t.Run("device statistics preferred for 5 and 197", func(t *testing.T) {
		stats := []ATADeviceStatistic{
			{Page: 3, Offset: 32, Flags: 0xC0, Value: 70000},
			{Page: 3, Offset: 56, Flags: 0xC0, Value: 80000},
		}
		s := decodeSMART(ataRaw(t, []fxAttr{{id: 5, raw: 0x0005_0005}, {id: 197, raw: 0x0005_0005}}, nil, stats, SMARTHealthPassed))
		assert.Equal(t, uint64(70000), s.ReallocatedSectors, "not truncated")
		assert.Equal(t, uint64(80000), s.PendingSectors, "not truncated")
	})
}

// fxSeagateHDD is a drive that passes every condition of the Seagate
// error-rate decoding. It is a built fixture, not a capture of a drive.
type fxSeagateHDD struct {
	model        string
	wwn          uint64
	rotationRate uint16
	version      uint16
	attrs        []fxAttr
}

func newFxSeagateHDD() fxSeagateHDD {
	return fxSeagateHDD{
		model: "ST20000NM007D-3DJ103", wwn: 0x5000_C500_1234_5678, rotationRate: 7200, version: 0x000A,
		attrs: []fxAttr{
			{id: 1, raw: 0x0003_0000_1000, reserved: 0x02},
			{id: 7, raw: 0x0004_0001_0000, reserved: 0xFF},
			{id: 195, raw: 0x0005_0000_1000, reserved: 0x01},
		},
	}
}

// decode reads the drive through the ATA layer and decodes the result.
func (f fxSeagateHDD) decode(t *testing.T) map[uint8]ATASMARTDecodedAttribute {
	t.Helper()
	d := &fakeATA{
		identify: buildATAIdentify(fxIdentify{
			model: f.model, smartSupported: true, smartEnabled: true, wwn: f.wwn, rotationRate: f.rotationRate,
		}),
		smartData:    withStructureVersion(buildATASMARTData(f.attrs), f.version),
		returnStatus: fxRegsPassed,
		powerMode:    0xFF,
	}
	r, err := readATA(context.Background(), d, smartOptions{})
	require.NoError(t, err)
	byID := map[uint8]ATASMARTDecodedAttribute{}
	for _, a := range decodeSMART(r).ATAAttributes {
		byID[a.ID] = a
	}
	require.Len(t, byID, len(f.attrs))
	return byID
}

func TestDecodeSeagateErrorRates(t *testing.T) {
	check := func(t *testing.T, f fxSeagateHDD, want map[uint8]int64) {
		t.Helper()
		got := f.decode(t)
		for id, n := range want {
			assert.Equal(t, "errors_in_window", got[id].Unit, "attribute %d", id)
			assert.Equal(t, n, got[id].Decoded, "attribute %d", id)
		}
	}
	t.Run("seagate read error rate", func(t *testing.T) {
		f := newFxSeagateHDD()
		f.attrs[0].reserved = 0
		check(t, f, map[uint8]int64{1: 3})
	})
	t.Run("24-bit count uses the reserved byte", func(t *testing.T) {
		check(t, newFxSeagateHDD(), map[uint8]int64{1: 0x02_0003})
	})
	t.Run("seek errors are 16 bits", func(t *testing.T) {
		check(t, newFxSeagateHDD(), map[uint8]int64{7: 4})
	})
	t.Run("attribute 195", func(t *testing.T) {
		check(t, newFxSeagateHDD(), map[uint8]int64{195: 0x01_0005})
	})
	t.Run("OEM model name", func(t *testing.T) {
		f := newFxSeagateHDD()
		f.model = "APPLE HDD ST1000DM003"
		check(t, f, map[uint8]int64{1: 0x02_0003, 7: 4, 195: 0x01_0005})
	})
	t.Run("operation counts alone are zero errors", func(t *testing.T) {
		// Attribute values users posted for an Exos X20 in smartmontools
		// pull request 247, on a built drive.
		f := newFxSeagateHDD()
		f.attrs = []fxAttr{{id: 1, raw: 7438519}, {id: 7, raw: 78249616}}
		check(t, f, map[uint8]int64{1: 0, 7: 0})
	})
	t.Run("every Seagate OUI", func(t *testing.T) {
		for _, oui := range []uint64{0x000C50, 0x0011C6, 0x0014C3, 0x001862, 0x001D38, 0x002037, 0x0024B6, 0xB45253} {
			f := newFxSeagateHDD()
			f.wwn = 5<<60 | oui<<36 | 0x1_2345_6789
			assert.Equal(t, "errors_in_window", f.decode(t)[1].Unit, "OUI %06X", oui)
		}
	})
}

// Each case breaks one condition of the gate and leaves the others met.
func TestDecodeSeagateGateFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		edit func(f *fxSeagateHDD)
	}{
		{"no WWN", func(f *fxSeagateHDD) { f.wwn = 0 }},
		{"WWN with NAA 6", func(f *fxSeagateHDD) { f.wwn = 0x6000_C500_1234_5678 }},
		{"WWN of another vendor", func(f *fxSeagateHDD) { f.wwn = 0x5001_4EE0_1234_5678 }},
		{"OUI 00-04-CF, layout not confirmed", func(f *fxSeagateHDD) { f.wwn = 0x5000_4CF0_1234_5678 }},
		{"SSD named ST", func(f *fxSeagateHDD) { f.model, f.rotationRate = "ST500HM000", 1 }},
		{"rotation rate not reported", func(f *fxSeagateHDD) { f.rotationRate = 0 }},
		{"rotation rate reserved, low", func(f *fxSeagateHDD) { f.rotationRate = 0x0400 }},
		{"rotation rate reserved, high", func(f *fxSeagateHDD) { f.rotationRate = 0xFFFF }},
		{"structure version 000Bh", func(f *fxSeagateHDD) { f.version = 0x000B }},
		{"structure version 0009h", func(f *fxSeagateHDD) { f.version = 0x0009 }},
		{"structure version 0A00h", func(f *fxSeagateHDD) { f.version = 0x0A00 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFxSeagateHDD()
			tt.edit(&f)
			for id, a := range f.decode(t) {
				assert.Empty(t, a.Unit, "attribute %d", id)
				assert.Zero(t, a.Decoded, "attribute %d", id)
			}
		})
	}
}

func TestDecodeSeagateGateMalformedWWN(t *testing.T) {
	for _, wwn := range []string{"", "5", "5000c5", "5000c50", "5000c5001234567", "5000c500123456789", "0x5000c500123456", "6000c50012345678"} {
		r := ataRaw(t, []fxAttr{{id: 1, raw: 0x0003_0000_1000}}, nil, nil, SMARTHealthPassed)
		r.Model = "ST20000NM007D-3DJ103"
		r.ATA.WWN, r.ATA.RotationRate, r.ATA.StructureVersion = wwn, 7200, 0x000A
		assert.Empty(t, decodeSMART(r).ATAAttributes[0].Unit, "WWN %q", wwn)
	}
}

func TestDecodeSMARTATADeviceStatisticsPreferred(t *testing.T) {
	stats := []ATADeviceStatistic{
		{Page: 1, Offset: 8, Flags: 0xC0, Value: 500},                // power-on resets
		{Page: 1, Offset: 16, Flags: 0xC0, Value: 20000},             // power-on hours
		{Page: 1, Offset: 24, Flags: 0xC0, Value: 10},                // sectors written
		{Page: 1, Offset: 40, Flags: 0xC0, Value: 1<<50 | 5},         // sectors read, 6-byte field
		{Page: 3, Offset: 32, Flags: 0xC0, Value: 7},                 // reallocated
		{Page: 3, Offset: 56, Flags: 0x80, Value: 99},                // candidates, not valid
		{Page: 4, Offset: 8, Flags: 0xC0, Value: 6},                  // reported uncorrectable
		{Page: 5, Offset: 8, Flags: 0xC0, Value: 0xFB},               // -5 C
		{Page: 6, Offset: 24, Flags: 0xC0, Value: 0xFF_0000_0002},    // CRC errors, 4-byte field
		{Page: 7, Offset: 8, Flags: 0xC0, Value: 0x1_0000_0000_0003}, // percentage used, 1 byte
	}
	r := ataRaw(t, fxAttrs, nil, stats, SMARTHealthPassed)
	r.ATA.LogicalSectorSize = 4096
	s := decodeSMART(r)
	assert.Equal(t, uint64(500), s.PowerCycles)
	assert.Equal(t, uint64(20000), s.PowerOnHours)
	assert.Equal(t, uint64(40960), s.BytesWritten)
	assert.Equal(t, uint64(5*4096), s.BytesRead, "bits above the 6-byte field ignored")
	assert.Equal(t, uint64(7), s.ReallocatedSectors)
	assert.Equal(t, uint64(2), s.PendingSectors, "invalid devstat falls back to attribute 197")
	assert.Equal(t, uint64(6), s.ReportedUncorrectable)
	assert.Equal(t, int64(-5), s.TemperatureCelsius)
	assert.Equal(t, uint64(2), s.InterfaceCRCErrors)
	assert.Equal(t, uint64(3), s.PercentageUsed)
	assert.True(t, s.Has(SMARTFieldPercentageUsed))
}

func TestDecodeSMARTATAHealth(t *testing.T) {
	s := decodeSMART(ataRaw(t, fxAttrs, nil, nil, SMARTHealthFailed))
	assert.Equal(t, SMARTHealthFailed, s.Health)
	require.NotEmpty(t, s.HealthReasons)
	assert.Contains(t, s.HealthReasons[0], "ata:")

	s = decodeSMART(ataRaw(t, fxAttrs, nil, nil, SMARTHealthUnknown))
	assert.Equal(t, SMARTHealthUnknown, s.Health)

	// Old-age attribute 194 at threshold: a reason, still passed.
	attrs := []fxAttr{{id: 194, flags: 0x22, value: 20, raw: 40}, {id: 5, flags: 0x33, value: 100}}
	s = decodeSMART(ataRaw(t, attrs, map[uint8]uint8{194: 20, 5: 36}, nil, SMARTHealthPassed))
	assert.Equal(t, SMARTHealthPassed, s.Health)
	require.Len(t, s.HealthReasons, 1)
	assert.Contains(t, s.HealthReasons[0], "194")

	// Pre-failure attribute 5 at threshold: failed, even with status unknown.
	attrs = []fxAttr{{id: 5, flags: 0x33, value: 36}}
	s = decodeSMART(ataRaw(t, attrs, map[uint8]uint8{5: 36}, nil, SMARTHealthUnknown))
	assert.Equal(t, SMARTHealthFailed, s.Health)
	require.Len(t, s.HealthReasons, 1)
	assert.True(t, s.ATAAttributes[0].FailingNow)
}

func TestDecodeSMARTSCSI(t *testing.T) {
	f := sasFake()
	r, err := readSCSIDevice(context.Background(), f, smartOptions{})
	require.NoError(t, err)
	s := decodeSMART(r)
	assert.Equal(t, SMARTHealthPassed, s.Health)
	assert.Equal(t, int64(38), s.TemperatureCelsius)
	assert.Equal(t, uint64(77), s.StartStopCycles)
	assert.Equal(t, uint64(6), s.MediaErrors)
	assert.Equal(t, uint64(60), s.PowerOnHours, "3600 minutes")
	assert.False(t, s.Has(SMARTFieldPercentageUsed))

	ie := func(asc, ascq, temp uint8) SMARTRawStat {
		return SMARTRawStat{Protocol: SMARTProtocolSCSI, SCSI: SCSIHealthLog{
			SupportedPages: []uint8{0x2F},
			Parameters:     []SCSILogParameter{{Page: 0x2F, Code: 0, Data: []byte{asc, ascq, temp}}},
		}}
	}
	s = decodeSMART(ie(0x5D, 0x10, 40))
	assert.Equal(t, SMARTHealthFailed, s.Health)
	require.Len(t, s.HealthReasons, 1)
	assert.Equal(t, int64(40), s.TemperatureCelsius, "IE temperature is the fallback")

	s = decodeSMART(ie(0x0B, 0x01, 0xFF))
	assert.Equal(t, SMARTHealthPassed, s.Health)
	assert.Len(t, s.HealthReasons, 1)
	assert.False(t, s.Has(SMARTFieldTemperatureCelsius), "FFh is not available")

	s = decodeSMART(SMARTRawStat{Protocol: SMARTProtocolSCSI, SCSI: SCSIHealthLog{
		Parameters: []SCSILogParameter{
			{Page: 0x0D, Code: 0, Data: []byte{0, 0xFF}},
			{Page: 0x11, Code: 1, Data: []byte{0, 0, 0, 12}},
			{Page: 0x03, Code: 6, Data: []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}}, // 9 bytes, saturates
		},
	}})
	assert.Equal(t, SMARTHealthUnknown, s.Health, "no IE page")
	assert.False(t, s.Has(SMARTFieldTemperatureCelsius))
	assert.Equal(t, uint64(12), s.PercentageUsed)
	assert.Equal(t, ^uint64(0), s.MediaErrors)
}

func TestDecodeSMARTSensor(t *testing.T) {
	s := decodeSMART(SMARTRawStat{Name: "nvme0n1", Protocol: SMARTProtocolSensor, Sensor: SMARTSensorReading{Source: "hwmon1", TemperatureCelsius: 0}})
	assert.Equal(t, SMARTHealthUnknown, s.Health)
	assert.True(t, s.Has(SMARTFieldTemperatureCelsius), "0 C is a reading")
	assert.Equal(t, []SMARTField{SMARTFieldTemperatureCelsius}, s.Reported)
}

func TestSMARTStatJSON(t *testing.T) {
	s := SMARTStat{Name: "sda", Health: SMARTHealthPassed, Reported: []SMARTField{SMARTFieldReallocatedSectors}}
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(s.String()), &m))
	assert.InDelta(t, 0.0, m["reallocatedSectors"], 0)
	assert.Equal(t, []any{"reallocatedSectors"}, m["reported"])

	r := SMARTRawStat{Name: "nvme0n1", Protocol: SMARTProtocolNVMe, NVMe: NVMeSMARTLog{AvailableSpare: 100}}
	require.NoError(t, json.Unmarshal([]byte(r.String()), &m))
	assert.Contains(t, m, "nvme")
	assert.NotContains(t, m, "ata")
	assert.NotContains(t, m, "scsi")
	assert.NotContains(t, m, "sensor")
}

func TestSMARTCollect(t *testing.T) {
	ok := func(name string) smartTarget {
		return smartTarget{name: name, device: "/dev/" + name, read: func(context.Context, smartOptions) (SMARTRawStat, error) {
			return SMARTRawStat{Protocol: SMARTProtocolNVMe}, nil
		}}
	}
	fail := func(name string, err error) smartTarget {
		return smartTarget{name: name, device: "/dev/" + name, read: func(context.Context, smartOptions) (SMARTRawStat, error) {
			return SMARTRawStat{}, err
		}}
	}
	targets := []smartTarget{ok("nvme0n1"), fail("sda", ErrSMARTNotSupported), fail("sdb", os.ErrPermission)}

	m, err := smartCollect(context.Background(), nil, targets)
	require.Len(t, m, 1)
	assert.Equal(t, "nvme0n1", m["nvme0n1"].Name)
	assert.Equal(t, "/dev/nvme0n1", m["nvme0n1"].Device)
	var w *Warnings
	require.ErrorAs(t, err, &w)
	require.Len(t, w.List, 2)
	require.ErrorIs(t, w.List[0], ErrSMARTNotSupported)
	assert.Contains(t, w.List[0].Error(), "sda")
	require.ErrorIs(t, w.List[1], os.ErrPermission)

	m, err = smartCollect(context.Background(), []string{"nvme0n1"}, targets)
	require.NoError(t, err)
	assert.Len(t, m, 1)

	m, err = smartCollect(context.Background(), []string{"sdz"}, targets)
	assert.Empty(t, m)
	require.ErrorAs(t, err, &w)
	require.ErrorIs(t, w.List[0], os.ErrNotExist)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = smartCollect(ctx, nil, targets)
	require.ErrorIs(t, err, context.Canceled)
}

func TestWithFallback(t *testing.T) {
	sensor := func(context.Context, smartOptions) (SMARTRawStat, error) {
		return SMARTRawStat{Protocol: SMARTProtocolSensor, Sensor: SMARTSensorReading{Source: "s", TemperatureCelsius: 40}}, nil
	}
	noSensor := func(context.Context, smartOptions) (SMARTRawStat, error) { return SMARTRawStat{}, errFake }
	failWith := func(err error) smartReadFunc {
		return func(context.Context, smartOptions) (SMARTRawStat, error) { return SMARTRawStat{}, err }
	}
	for _, cause := range []error{os.ErrPermission, ErrSMARTNotSupported, ErrSMARTDisabled} {
		r, err := withFallback(failWith(cause), sensor)(context.Background(), smartOptions{})
		require.NoError(t, err, "cause %v", cause)
		assert.Equal(t, SMARTProtocolSensor, r.Protocol)
	}
	for _, cause := range []error{ErrDeviceStandby, context.Canceled, context.DeadlineExceeded} {
		_, err := withFallback(failWith(cause), sensor)(context.Background(), smartOptions{})
		require.ErrorIs(t, err, cause)
	}
	_, err := withFallback(failWith(os.ErrPermission), noSensor)(context.Background(), smartOptions{})
	require.ErrorIs(t, err, os.ErrPermission, "fallback failure keeps the original error")
	_, err = withFallback(failWith(os.ErrPermission), nil)(context.Background(), smartOptions{})
	require.ErrorIs(t, err, os.ErrPermission, "nil fallback")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = withFallback(failWith(os.ErrPermission), sensor)(ctx, smartOptions{})
	require.ErrorIs(t, err, os.ErrPermission, "no fallback after cancel")
}
