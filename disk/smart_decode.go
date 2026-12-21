// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"os"
)

// smartTarget is one device an OS transport can read.
type smartTarget struct {
	name   string
	device string
	read   func(ctx context.Context, opts smartOptions) (SMARTRawStat, error)
}

// smartCollect reads the targets selected by names (all when names is
// empty). Each failure becomes a warning wrapped with the device name.
func smartCollect(ctx context.Context, names []string, targets []smartTarget) (map[string]SMARTRawStat, error) {
	opts := smartOptionsFrom(ctx)
	ret := make(map[string]SMARTRawStat)
	warnings := Warnings{Verbose: true}
	selected := targets
	if len(names) > 0 {
		selected = nil
		for _, n := range names {
			found := false
			for _, t := range targets {
				if t.name == n {
					selected = append(selected, t)
					found = true
					break
				}
			}
			if !found {
				warnings.Add(fmt.Errorf("%s: %w", n, os.ErrNotExist))
			}
		}
	}
	for _, t := range selected {
		if err := ctx.Err(); err != nil {
			return ret, err
		}
		r, err := t.read(ctx, opts)
		if err != nil {
			warnings.Add(fmt.Errorf("%s (%s): %w", t.name, t.device, err))
			continue
		}
		r.Name = t.name
		if r.Device == "" {
			r.Device = t.device
		}
		ret[t.name] = r
	}
	return ret, warnings.Reference()
}

func (s *SMARTStat) setU(f SMARTField, dst *uint64, v uint64) {
	if s.Has(f) {
		return
	}
	*dst = v
	s.Reported = append(s.Reported, f)
}

func (s *SMARTStat) setTemp(v int64) {
	if s.Has(SMARTFieldTemperatureCelsius) {
		return
	}
	s.TemperatureCelsius = v
	s.Reported = append(s.Reported, SMARTFieldTemperatureCelsius)
}

func satMul(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return ^uint64(0)
	}
	return lo
}

func satAdd(a, b uint64) uint64 {
	s, c := bits.Add64(a, b, 0)
	if c != 0 {
		return ^uint64(0)
	}
	return s
}

// decodeSMART interprets raw device data. It never reads a device.
func decodeSMART(r SMARTRawStat) SMARTStat {
	s := SMARTStat{
		Name:             r.Name,
		Device:           r.Device,
		Protocol:         r.Protocol,
		Model:            r.Model,
		SerialNumber:     r.SerialNumber,
		FirmwareRevision: r.FirmwareRevision,
		Health:           SMARTHealthUnknown,
		Reported:         []SMARTField{},
	}
	switch r.Protocol {
	case SMARTProtocolATA:
		decodeATA(&s, r)
	case SMARTProtocolNVMe:
		decodeNVMe(&s, r.NVMe)
	case SMARTProtocolSCSI:
		decodeSCSI(&s, r.SCSI)
	case SMARTProtocolSensor:
		s.setTemp(r.Sensor.TemperatureCelsius)
	}
	return s
}

var nvmeCriticalWarningReasons = [6]string{
	"nvme: available spare below threshold",
	"nvme: temperature outside its threshold",
	"nvme: reliability degraded by media or internal errors",
	"nvme: media placed in read-only mode",
	"nvme: volatile memory backup device failed",
	"nvme: persistent memory region read-only or unreliable",
}

const nvmeDataUnitBytes = 512 * 1000

func decodeNVMe(s *SMARTStat, l NVMeSMARTLog) {
	cw := l.CriticalWarning & 0x3F
	s.Health = SMARTHealthPassed
	for bit, reason := range nvmeCriticalWarningReasons {
		if cw&(1<<bit) != 0 {
			s.HealthReasons = append(s.HealthReasons, reason)
		}
	}
	if l.EnduranceGroupCriticalWarning != 0 {
		s.HealthReasons = append(s.HealthReasons, fmt.Sprintf("nvme: endurance group critical warning %02Xh", l.EnduranceGroupCriticalWarning))
	}
	if len(s.HealthReasons) > 0 {
		s.Health = SMARTHealthFailed
	}
	if l.CompositeTemperatureKelvin != 0 {
		s.setTemp(int64(l.CompositeTemperatureKelvin) - 273)
	}
	s.setU(SMARTFieldPowerOnHours, &s.PowerOnHours, l.PowerOnHours.Saturated())
	s.setU(SMARTFieldPowerCycles, &s.PowerCycles, l.PowerCycles.Saturated())
	s.setU(SMARTFieldPercentageUsed, &s.PercentageUsed, uint64(l.PercentageUsed))
	s.setU(SMARTFieldAvailableSparePercent, &s.AvailableSparePercent, uint64(l.AvailableSpare))
	s.setU(SMARTFieldAvailableSpareThreshold, &s.AvailableSpareThreshold, uint64(l.AvailableSpareThreshold))
	s.setU(SMARTFieldMediaErrors, &s.MediaErrors, l.MediaErrors.Saturated())
	s.setU(SMARTFieldUnsafeShutdowns, &s.UnsafeShutdowns, l.UnsafeShutdowns.Saturated())
	s.setU(SMARTFieldCriticalWarning, &s.CriticalWarning, uint64(cw))
	s.setU(SMARTFieldErrorLogEntries, &s.ErrorLogEntries, l.ErrorLogEntries.Saturated())
	s.setU(SMARTFieldBytesRead, &s.BytesRead, satMul(l.DataUnitsRead.Saturated(), nvmeDataUnitBytes))
	s.setU(SMARTFieldBytesWritten, &s.BytesWritten, satMul(l.DataUnitsWritten.Saturated(), nvmeDataUnitBytes))
}

// ataAttributeNames covers only IDs whose meaning is the same across
// vendors. The names are this package's own.
var ataAttributeNames = map[uint8]string{
	1:   "raw_read_error_rate",
	3:   "spin_up_time",
	4:   "start_stop_count",
	5:   "reallocated_sectors",
	7:   "seek_error_rate",
	9:   "power_on_hours",
	10:  "spin_retry_count",
	12:  "power_cycle_count",
	187: "reported_uncorrectable",
	188: "command_timeout",
	190: "airflow_temperature",
	194: "temperature",
	196: "reallocation_events",
	197: "pending_sectors",
	198: "offline_uncorrectable",
	199: "interface_crc_errors",
}

// ataCountAttributes hold an event count in the low 32 raw bits.
var ataCountAttributes = map[uint8]bool{4: true, 10: true, 12: true, 187: true, 196: true, 198: true, 199: true}

// ataCount16Attributes hold an event count in the low 16 raw bits. Some
// drives keep a second 16-bit counter in bits 31:16 (Seagate counts events
// since SMART was last reset there), so reading 32 bits would turn 5
// reallocated sectors into 327685. The cost is that a count above 65535 is
// truncated on drives that use more bits. Device Statistics have no such
// limit and are preferred.
var ataCount16Attributes = map[uint8]bool{5: true, 197: true}

// ataTemperature reads a temperature from the low raw byte, where every
// vendor puts the current value. Some vendors pack the minimum and
// maximum into the upper bytes; those are ignored. Values outside
// -40..127 are not believable and are rejected.
func ataTemperature(raw uint64) (int64, bool) {
	t := int64(int8(raw))
	return t, t >= -40 && t <= 127
}

// ataSeagateOUIs are the IEEE OUIs registered to Seagate Technology that
// identify drives using the layout below. 00-04-CF is also registered to
// Seagate but is left out: it appears on drives of Samsung heritage too,
// where the layout is not confirmed.
var ataSeagateOUIs = map[string]bool{
	"000c50": true, "0011c6": true, "0014c3": true, "001862": true,
	"001d38": true, "002037": true, "0024b6": true, "b45253": true,
}

// ataSeagateLayoutVersion is the SMART structure version whose raw layout
// of attributes 1, 7 and 195 is known. Later versions move the error count
// of 1 and 7.
const ataSeagateLayoutVersion = 0x000A

// ataSeagateErrorLayout reports whether attributes 1, 7 and 195 use the
// Seagate hard drive layout. Every condition must hold, so a drive with a
// missing or unknown value is left raw: a wrong decode could report zero
// errors on a failing drive. The model name is not used, because some
// Seagate SSDs share the "ST" prefix and some OEM drives do not carry it.
func ataSeagateErrorLayout(a ATASMARTData) bool {
	if len(a.WWN) != 16 || a.WWN[0] != '5' || !ataSeagateOUIs[a.WWN[1:7]] {
		return false
	}
	rotational := a.RotationRate >= 0x0401 && a.RotationRate <= 0xFFFE
	return rotational && a.StructureVersion == ataSeagateLayoutVersion
}

// unitErrorsInWindow is the unit of an error count the drive clears after a
// fixed amount of traffic.
const unitErrorsInWindow = "errors_in_window"

// decodeATAAttribute interprets the raw value where its meaning is known.
//
// Attributes 1, 7 and 195 are vendor encoded and stay raw unless
// seagateErrors is set, see ataSeagateErrorLayout. The layout is a fact
// taken from Seagate's openSeaChest (opensea-operations, src/smart.c): an
// operation count in raw bytes 3-0 and an error count above it, in bytes
// 5-4 for attribute 7 and in bytes 6-4 for 1 and 195, where byte 6 is the
// reserved byte of the entry.
func decodeATAAttribute(a ATASMARTAttribute, seagateErrors bool) ATASMARTDecodedAttribute {
	d := ATASMARTDecodedAttribute{
		ATASMARTAttribute: a,
		Name:              ataAttributeNames[a.ID],
		Prefailure:        a.IsPrefailure(),
		FailingNow:        a.IsFailingNow(),
	}
	switch {
	case ataCountAttributes[a.ID]:
		d.Decoded, d.Unit = int64(uint32(a.Raw)), "count"
	case ataCount16Attributes[a.ID]:
		d.Decoded, d.Unit = int64(uint16(a.Raw)), "count"
	case a.ID == 9:
		d.Decoded, d.Unit = int64(uint32(a.Raw)), "hours"
	case a.ID == 194 || a.ID == 190:
		if t, ok := ataTemperature(a.Raw); ok {
			d.Decoded, d.Unit = t, "celsius"
		}
	case seagateErrors && a.ID == 7:
		d.Decoded, d.Unit = int64(uint16(a.Raw>>32)), unitErrorsInWindow
	case seagateErrors && (a.ID == 1 || a.ID == 195):
		d.Decoded, d.Unit = int64(a.Reserved)<<16|int64(uint16(a.Raw>>32)), unitErrorsInWindow
	}
	return d
}

// ATA Device Statistics locations (ACS-4 Device Statistics log), as page,
// byte offset and value width in bytes.
type ataDevStatLoc struct {
	page   uint8
	offset uint16
	width  uint
}

var (
	dsPowerOnResets  = ataDevStatLoc{0x01, 8, 4}
	dsPowerOnHours   = ataDevStatLoc{0x01, 16, 4}
	dsSectorsWritten = ataDevStatLoc{0x01, 24, 6}
	dsSectorsRead    = ataDevStatLoc{0x01, 40, 6}
	dsReallocated    = ataDevStatLoc{0x03, 32, 4}
	dsReallocCands   = ataDevStatLoc{0x03, 56, 4}
	dsReportedUncorr = ataDevStatLoc{0x04, 8, 4}
	dsCurrentTemp    = ataDevStatLoc{0x05, 8, 1}
	dsCRCErrors      = ataDevStatLoc{0x06, 24, 4}
	dsPercentageUsed = ataDevStatLoc{0x07, 8, 1}
)

func ataDevStat(stats []ATADeviceStatistic, loc ataDevStatLoc) (uint64, bool) {
	for _, d := range stats {
		if d.Page == loc.page && d.Offset == loc.offset && d.Valid() {
			return d.Value & (1<<(8*loc.width) - 1), true
		}
	}
	return 0, false
}

func decodeATA(s *SMARTStat, r SMARTRawStat) {
	a := r.ATA
	ds := a.DeviceStatistics
	setDS := func(f SMARTField, dst *uint64, loc ataDevStatLoc) {
		if v, ok := ataDevStat(ds, loc); ok {
			s.setU(f, dst, v)
		}
	}
	// Device Statistics are the spec-defined source, so they go first.
	if v, ok := ataDevStat(ds, dsCurrentTemp); ok {
		s.setTemp(int64(int8(v)))
	}
	setDS(SMARTFieldPowerOnHours, &s.PowerOnHours, dsPowerOnHours)
	setDS(SMARTFieldPowerCycles, &s.PowerCycles, dsPowerOnResets)
	setDS(SMARTFieldReallocatedSectors, &s.ReallocatedSectors, dsReallocated)
	setDS(SMARTFieldPendingSectors, &s.PendingSectors, dsReallocCands)
	setDS(SMARTFieldReportedUncorrectable, &s.ReportedUncorrectable, dsReportedUncorr)
	setDS(SMARTFieldInterfaceCRCErrors, &s.InterfaceCRCErrors, dsCRCErrors)
	setDS(SMARTFieldPercentageUsed, &s.PercentageUsed, dsPercentageUsed)
	sector := uint64(a.LogicalSectorSize)
	if sector == 0 {
		sector = 512
	}
	if v, ok := ataDevStat(ds, dsSectorsRead); ok {
		s.setU(SMARTFieldBytesRead, &s.BytesRead, satMul(v, sector))
	}
	if v, ok := ataDevStat(ds, dsSectorsWritten); ok {
		s.setU(SMARTFieldBytesWritten, &s.BytesWritten, satMul(v, sector))
	}

	byID := make(map[uint8]ATASMARTAttribute, len(a.Attributes))
	for _, at := range a.Attributes {
		if _, dup := byID[at.ID]; !dup {
			byID[at.ID] = at
		}
	}
	low32 := func(f SMARTField, dst *uint64, id uint8) {
		if at, ok := byID[id]; ok {
			s.setU(f, dst, uint64(uint32(at.Raw)))
		}
	}
	low16 := func(f SMARTField, dst *uint64, id uint8) {
		if at, ok := byID[id]; ok {
			s.setU(f, dst, uint64(uint16(at.Raw)))
		}
	}
	for _, id := range []uint8{194, 190} {
		if at, ok := byID[id]; ok {
			if t, ok := ataTemperature(at.Raw); ok {
				s.setTemp(t)
			}
		}
	}
	low32(SMARTFieldPowerOnHours, &s.PowerOnHours, 9)
	low32(SMARTFieldPowerCycles, &s.PowerCycles, 12)
	// See ataCount16Attributes.
	low16(SMARTFieldReallocatedSectors, &s.ReallocatedSectors, 5)
	low16(SMARTFieldPendingSectors, &s.PendingSectors, 197)
	low32(SMARTFieldUncorrectableSectors, &s.UncorrectableSectors, 198)
	low32(SMARTFieldReportedUncorrectable, &s.ReportedUncorrectable, 187)
	low32(SMARTFieldInterfaceCRCErrors, &s.InterfaceCRCErrors, 199)

	seagateErrors := ataSeagateErrorLayout(a)
	prefailFailing := false
	for _, at := range a.Attributes {
		d := decodeATAAttribute(at, seagateErrors)
		s.ATAAttributes = append(s.ATAAttributes, d)
		if d.FailingNow {
			name := d.Name
			if name == "" {
				name = "vendor specific"
			}
			s.HealthReasons = append(s.HealthReasons, fmt.Sprintf("ata: attribute %d (%s) at or below threshold", d.ID, name))
			if d.Prefailure {
				prefailFailing = true
			}
		}
	}
	s.Health = a.ReturnStatus
	if s.Health == "" {
		s.Health = SMARTHealthUnknown
	}
	if a.ReturnStatus == SMARTHealthFailed {
		s.HealthReasons = append([]string{"ata: SMART RETURN STATUS reports a threshold exceeded"}, s.HealthReasons...)
	}
	if prefailFailing {
		s.Health = SMARTHealthFailed
	}
}

func scsiParam(l SCSIHealthLog, page uint8, code uint16) ([]byte, bool) {
	for _, p := range l.Parameters {
		if p.Page == page && p.Code == code {
			return p.Data, true
		}
	}
	return nil, false
}

// beUint reads a big-endian counter of any length, saturating when it
// does not fit in 64 bits.
func beUint(b []byte) uint64 {
	for len(b) > 8 {
		if b[0] != 0 {
			return ^uint64(0)
		}
		b = b[1:]
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

const scsiTempNotAvailable = 0xFF

func decodeSCSI(s *SMARTStat, l SCSIHealthLog) {
	if d, ok := scsiParam(l, 0x0D, 0x0000); ok && len(d) >= 2 && d[1] != scsiTempNotAvailable {
		s.setTemp(int64(d[1]))
	}
	if d, ok := scsiParam(l, 0x2F, 0x0000); ok && len(d) >= 1 {
		asc := d[0]
		var ascq uint8
		if len(d) >= 2 {
			ascq = d[1]
		}
		s.Health = SMARTHealthPassed
		switch asc {
		case 0x00:
		case 0x5D:
			s.Health = SMARTHealthFailed
			s.HealthReasons = append(s.HealthReasons, fmt.Sprintf("scsi: failure prediction threshold exceeded (ASC 5Dh ASCQ %02Xh)", ascq))
		default:
			s.HealthReasons = append(s.HealthReasons, fmt.Sprintf("scsi: informational exception ASC %02Xh ASCQ %02Xh", asc, ascq))
		}
		if len(d) >= 3 && d[2] != scsiTempNotAvailable {
			s.setTemp(int64(d[2]))
		}
	}
	if d, ok := scsiParam(l, 0x0E, 0x0004); ok {
		s.setU(SMARTFieldStartStopCycles, &s.StartStopCycles, beUint(d))
	}
	var media uint64
	haveMedia := false
	for _, page := range []uint8{0x02, 0x03, 0x05} {
		if d, ok := scsiParam(l, page, 0x0006); ok {
			media = satAdd(media, beUint(d))
			haveMedia = true
		}
	}
	if haveMedia {
		s.setU(SMARTFieldMediaErrors, &s.MediaErrors, media)
	}
	if d, ok := scsiParam(l, 0x15, 0x0000); ok && len(d) >= 4 {
		s.setU(SMARTFieldPowerOnHours, &s.PowerOnHours, uint64(binary.BigEndian.Uint32(d))/60)
	}
	if d, ok := scsiParam(l, 0x11, 0x0001); ok && len(d) >= 4 {
		s.setU(SMARTFieldPercentageUsed, &s.PercentageUsed, uint64(d[3]))
	}
}

type smartReadFunc = func(context.Context, smartOptions) (SMARTRawStat, error)

// withFallback runs fallback when read fails, typically for lack of
// privilege or of a health interface, and returns its result instead. A
// drive skipped for standby stays skipped, since a sensor read can wake it,
// and a cancelled context is not retried. When the fallback fails too, the
// original error is kept.
func withFallback(read, fallback smartReadFunc) smartReadFunc {
	return func(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
		r, err := read(ctx, opts)
		if err == nil || fallback == nil || ctx.Err() != nil || errors.Is(err, ErrDeviceStandby) ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return r, err
		}
		fr, ferr := fallback(ctx, opts)
		if ferr != nil {
			return r, err
		}
		return fr, nil
	}
}
