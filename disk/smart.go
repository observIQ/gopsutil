// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// SMARTProtocol is the protocol the health data was read with.
type SMARTProtocol string

const (
	// SMARTProtocolATA is native ATA, or ATA through a SCSI layer (SAT,
	// ATA PASS-THROUGH).
	SMARTProtocolATA SMARTProtocol = "ata"
	// SMARTProtocolNVMe is the NVMe SMART / Health Information log page.
	SMARTProtocolNVMe SMARTProtocol = "nvme"
	// SMARTProtocolSCSI is SCSI LOG SENSE, used for SAS and other SCSI disks.
	SMARTProtocolSCSI SMARTProtocol = "scsi"
	// SMARTProtocolSensor means only an unprivileged temperature sensor
	// could be read (Linux hwmon, Windows StorageDeviceTemperatureProperty).
	// Health is always SMARTHealthUnknown for this protocol.
	SMARTProtocolSensor SMARTProtocol = "sensor"
)

// SMARTHealth is the overall health verdict for a device.
type SMARTHealth string

const (
	SMARTHealthPassed  SMARTHealth = "passed"
	SMARTHealthFailed  SMARTHealth = "failed"
	SMARTHealthUnknown SMARTHealth = "unknown"
)

// SMARTField names a normalized field of SMARTStat. Its value is the JSON
// name of that field.
type SMARTField string

const (
	SMARTFieldTemperatureCelsius      SMARTField = "temperatureCelsius"
	SMARTFieldPowerOnHours            SMARTField = "powerOnHours"
	SMARTFieldPowerCycles             SMARTField = "powerCycles"
	SMARTFieldReallocatedSectors      SMARTField = "reallocatedSectors"
	SMARTFieldPendingSectors          SMARTField = "pendingSectors"
	SMARTFieldUncorrectableSectors    SMARTField = "uncorrectableSectors"
	SMARTFieldReportedUncorrectable   SMARTField = "reportedUncorrectable"
	SMARTFieldInterfaceCRCErrors      SMARTField = "interfaceCrcErrors"
	SMARTFieldPercentageUsed          SMARTField = "percentageUsed"
	SMARTFieldAvailableSparePercent   SMARTField = "availableSparePercent"
	SMARTFieldAvailableSpareThreshold SMARTField = "availableSpareThreshold"
	SMARTFieldMediaErrors             SMARTField = "mediaErrors"
	SMARTFieldUnsafeShutdowns         SMARTField = "unsafeShutdowns"
	SMARTFieldCriticalWarning         SMARTField = "criticalWarning"
	SMARTFieldErrorLogEntries         SMARTField = "errorLogEntries"
	SMARTFieldBytesRead               SMARTField = "bytesRead"
	SMARTFieldBytesWritten            SMARTField = "bytesWritten"
	SMARTFieldStartStopCycles         SMARTField = "startStopCycles"
)

// SMARTStat is the decoded health of one physical disk.
//
// The numeric fields are plain values, like every other gopsutil stat type.
// A device that does not report a value leaves the field at zero, and zero is
// also a real reading (zero reallocated sectors is the healthy answer). To
// tell the two apart, Reported lists every numeric field the device did
// report, by JSON name. Use Has to test it.
type SMARTStat struct {
	// Name is the key IOCounters uses for the same disk: sda, nvme0n1,
	// ada0, wd0, sd0, PhysicalDrive0, disk0.
	Name string `json:"name"`
	// Device is the path actually opened, such as /dev/nvme0 or
	// \\.\PhysicalDrive0.
	Device           string        `json:"device"`
	Protocol         SMARTProtocol `json:"protocol"`
	Model            string        `json:"model"`
	SerialNumber     string        `json:"serialNumber"`
	FirmwareRevision string        `json:"firmwareRevision"`

	Health SMARTHealth `json:"health"`
	// HealthReasons explains a failed verdict, or a passed one with
	// warnings, one entry per cause.
	HealthReasons []string `json:"healthReasons,omitempty"`

	// Reported lists the numeric fields below that the device reported.
	Reported []SMARTField `json:"reported"`

	TemperatureCelsius int64  `json:"temperatureCelsius"`
	PowerOnHours       uint64 `json:"powerOnHours"`
	PowerCycles        uint64 `json:"powerCycles"`
	// ReallocatedSectors is Device Statistics 03h, or the low 16 raw bits
	// of ATA attribute 5, where counts above 65535 are truncated.
	// SCSI grown defects are not included.
	ReallocatedSectors uint64 `json:"reallocatedSectors"`
	// PendingSectors is the Device Statistics reallocation candidates, or
	// the low 16 raw bits of ATA attribute 197, where counts above 65535
	// are truncated.
	PendingSectors uint64 `json:"pendingSectors"`
	// UncorrectableSectors is ATA attribute 198 (offline uncorrectable).
	UncorrectableSectors uint64 `json:"uncorrectableSectors"`
	// ReportedUncorrectable is ATA attribute 187 or Device Statistics 04h.
	ReportedUncorrectable uint64 `json:"reportedUncorrectable"`
	// InterfaceCRCErrors is ATA attribute 199 or Device Statistics 06h.
	InterfaceCRCErrors uint64 `json:"interfaceCrcErrors"`
	// PercentageUsed is the endurance estimate (NVMe, ATA Device
	// Statistics 07h, SCSI page 11h). It can exceed 100.
	PercentageUsed          uint64 `json:"percentageUsed"`
	AvailableSparePercent   uint64 `json:"availableSparePercent"`
	AvailableSpareThreshold uint64 `json:"availableSpareThreshold"`
	// MediaErrors is the NVMe media and data integrity error count, or
	// the SCSI total of uncorrected read, write and verify errors.
	MediaErrors     uint64 `json:"mediaErrors"`
	UnsafeShutdowns uint64 `json:"unsafeShutdowns"`
	// CriticalWarning is the NVMe critical warning bit field, bits 0-5.
	CriticalWarning uint64 `json:"criticalWarning"`
	ErrorLogEntries uint64 `json:"errorLogEntries"`
	// BytesRead and BytesWritten saturate at math.MaxUint64.
	BytesRead       uint64 `json:"bytesRead"`
	BytesWritten    uint64 `json:"bytesWritten"`
	StartStopCycles uint64 `json:"startStopCycles"`

	// ATAAttributes holds the ATA attribute table with decoded values.
	ATAAttributes []ATASMARTDecodedAttribute `json:"ataAttributes,omitempty"`
}

// Has reports whether the device reported field f.
func (s SMARTStat) Has(f SMARTField) bool {
	for _, r := range s.Reported {
		if r == f {
			return true
		}
	}
	return false
}

func (s SMARTStat) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}

// SMARTRawStat is the health data of one physical disk as the device
// returned it, parsed into fields but not interpreted. Exactly one of ATA,
// NVMe, SCSI and Sensor is filled, the one Protocol names. The others are
// zero and left out of the JSON form.
type SMARTRawStat struct {
	Name             string        `json:"name"`
	Device           string        `json:"device"`
	Protocol         SMARTProtocol `json:"protocol"`
	Model            string        `json:"model"`
	SerialNumber     string        `json:"serialNumber"`
	FirmwareRevision string        `json:"firmwareRevision"`

	ATA    ATASMARTData       `json:"ata,omitzero"`
	NVMe   NVMeSMARTLog       `json:"nvme,omitzero"`
	SCSI   SCSIHealthLog      `json:"scsi,omitzero"`
	Sensor SMARTSensorReading `json:"sensor,omitzero"`
}

func (s SMARTRawStat) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}

// SMARTSensorReading is a temperature from an unprivileged sensor.
type SMARTSensorReading struct {
	// Source names the sensor, such as "hwmon2" or
	// "StorageDeviceTemperatureProperty".
	Source             string `json:"source"`
	TemperatureCelsius int64  `json:"temperatureCelsius"`
}

// ATASMARTAttribute is one entry of the ATA SMART attribute table, as read.
type ATASMARTAttribute struct {
	ID    uint8  `json:"id"`
	Flags uint16 `json:"flags"`
	// Value is the normalized current value.
	Value uint8 `json:"value"`
	Worst uint8 `json:"worst"`
	// Threshold is only meaningful when HasThreshold is true. It is false
	// when SMART READ ATTRIBUTE THRESHOLDS failed or had no entry for ID.
	Threshold    uint8 `json:"threshold"`
	HasThreshold bool  `json:"hasThreshold"`
	// Raw is the 48-bit raw value, little-endian, uninterpreted.
	Raw uint64 `json:"raw"`
	// Reserved is the last byte of the 12-byte entry, after the raw
	// value. Some vendors use it as a seventh raw byte.
	Reserved uint8 `json:"reserved"`
}

// IsPrefailure reports flags bit 0: a value at or below the threshold
// predicts failure.
func (a ATASMARTAttribute) IsPrefailure() bool { return a.Flags&1 != 0 }

// IsFailingNow reports a non-zero threshold that the value has reached.
func (a ATASMARTAttribute) IsFailingNow() bool {
	return a.HasThreshold && a.Threshold != 0 && a.Value <= a.Threshold
}

// ATADeviceStatistic is one supported entry of the ATA Device Statistics
// log (log address 04h).
type ATADeviceStatistic struct {
	Page   uint8  `json:"page"`
	Offset uint16 `json:"offset"`
	// Flags is the top byte of the entry: bit 7 supported, bit 6 valid,
	// bit 5 normalized, bit 4 DSN condition met, bit 3 monitored condition
	// met.
	Flags uint8 `json:"flags"`
	// Value is the low 56 bits of the entry. The defined width of the
	// statistic may be narrower.
	Value uint64 `json:"value"`
}

// Valid reports flags bits 7 and 6: the statistic is supported and its
// value is valid.
func (d ATADeviceStatistic) Valid() bool { return d.Flags&0xC0 == 0xC0 }

// ATASMARTData is the ATA health data as read.
type ATASMARTData struct {
	SMARTSupported bool `json:"smartSupported"`
	SMARTEnabled   bool `json:"smartEnabled"`
	// ReturnStatus is the SMART RETURN STATUS verdict, SMARTHealthUnknown
	// when the command or its output registers were not available.
	ReturnStatus      SMARTHealth `json:"returnStatus"`
	LogicalSectorSize uint32      `json:"logicalSectorSize"`
	// WWN is the World Wide Name from IDENTIFY DEVICE as 16 lowercase hex
	// digits: the NAA digit 5, the manufacturer's 6-digit IEEE OUI, then
	// the unique ID. It is "" when the device does not report a valid one.
	WWN string `json:"wwn"`
	// RotationRate is the nominal media rotation rate from IDENTIFY
	// DEVICE word 217, as read: 0 not reported, 1 non-rotating media,
	// 0401h-FFFEh revolutions per minute. Other values are reserved.
	RotationRate uint16 `json:"rotationRate"`
	// StructureVersion is bytes 0-1 of the SMART READ DATA sector, the
	// version of the vendor's data layout.
	StructureVersion uint16              `json:"structureVersion"`
	Attributes       []ATASMARTAttribute `json:"attributes"`
	// DeviceStatistics holds only the entries the device marks supported.
	DeviceStatistics []ATADeviceStatistic `json:"deviceStatistics,omitempty"`
}

// ATASMARTDecodedAttribute is an attribute with its raw value interpreted
// where the meaning of the raw value is known.
type ATASMARTDecodedAttribute struct {
	ATASMARTAttribute
	// Name is a generic name for IDs whose meaning is stable across
	// vendors, "" otherwise.
	Name       string `json:"name"`
	Prefailure bool   `json:"prefailure"`
	FailingNow bool   `json:"failingNow"`
	// Decoded is the interpreted raw value, in Unit. Unit is "" when the
	// raw value has no known interpretation, and Decoded is then 0.
	//
	// Unit "errors_in_window" (attributes 1, 7 and 195 of some Seagate hard
	// drives) is a counter the drive resets after a fixed amount of
	// traffic, not a lifetime total.
	Decoded int64  `json:"decoded"`
	Unit    string `json:"unit,omitempty"`
}

// NVMeSMARTLog is the NVMe SMART / Health Information log page (02h).
// 128-bit counters are split into Lo and Hi halves.
type NVMeSMARTLog struct {
	CriticalWarning                 uint8     `json:"criticalWarning"`
	CompositeTemperatureKelvin      uint16    `json:"compositeTemperatureKelvin"`
	AvailableSpare                  uint8     `json:"availableSpare"`
	AvailableSpareThreshold         uint8     `json:"availableSpareThreshold"`
	PercentageUsed                  uint8     `json:"percentageUsed"`
	EnduranceGroupCriticalWarning   uint8     `json:"enduranceGroupCriticalWarning"`
	DataUnitsRead                   Uint128   `json:"dataUnitsRead"`
	DataUnitsWritten                Uint128   `json:"dataUnitsWritten"`
	HostReadCommands                Uint128   `json:"hostReadCommands"`
	HostWriteCommands               Uint128   `json:"hostWriteCommands"`
	ControllerBusyTimeMinutes       Uint128   `json:"controllerBusyTimeMinutes"`
	PowerCycles                     Uint128   `json:"powerCycles"`
	PowerOnHours                    Uint128   `json:"powerOnHours"`
	UnsafeShutdowns                 Uint128   `json:"unsafeShutdowns"`
	MediaErrors                     Uint128   `json:"mediaErrors"`
	ErrorLogEntries                 Uint128   `json:"errorLogEntries"`
	WarningTemperatureTimeMinutes   uint32    `json:"warningTemperatureTimeMinutes"`
	CriticalTemperatureTimeMinutes  uint32    `json:"criticalTemperatureTimeMinutes"`
	TemperatureSensorsKelvin        [8]uint16 `json:"temperatureSensorsKelvin"`
	ThermalMgmtTemp1TransitionCount uint32    `json:"thermalMgmtTemp1TransitionCount"`
	ThermalMgmtTemp2TransitionCount uint32    `json:"thermalMgmtTemp2TransitionCount"`
	ThermalMgmtTemp1TotalSeconds    uint32    `json:"thermalMgmtTemp1TotalSeconds"`
	ThermalMgmtTemp2TotalSeconds    uint32    `json:"thermalMgmtTemp2TotalSeconds"`
}

// Uint128 is an unsigned 128-bit counter.
type Uint128 struct {
	Lo uint64 `json:"lo"`
	Hi uint64 `json:"hi"`
}

// Saturated returns the counter as a uint64, or math.MaxUint64 when it
// does not fit.
func (u Uint128) Saturated() uint64 {
	if u.Hi != 0 {
		return ^uint64(0)
	}
	return u.Lo
}

// SCSIHealthLog is the SCSI LOG SENSE data as read.
type SCSIHealthLog struct {
	// SupportedPages is the list from LOG SENSE page 00h.
	SupportedPages []uint8 `json:"supportedPages"`
	// Parameters holds every parameter of the health-related pages that
	// the device supports.
	Parameters []SCSILogParameter `json:"parameters"`
}

// SCSILogParameter is one LOG SENSE parameter.
type SCSILogParameter struct {
	Page    uint8  `json:"page"`
	Code    uint16 `json:"code"`
	Control uint8  `json:"control"`
	Data    []byte `json:"data"`
}

// Sentinel errors for SMART. Use errors.Is. Permission failures are
// wrapped so that errors.Is(err, os.ErrPermission) is true.
var (
	// ErrSMARTNotSupported means the device has no health interface
	// (virtio-blk, most USB bridges, hardware RAID volumes, optical drives).
	ErrSMARTNotSupported = errors.New("SMART not supported by device")
	// ErrSMARTDisabled means the ATA SMART feature set is supported but
	// disabled. It is never enabled by this package.
	ErrSMARTDisabled = errors.New("SMART disabled on device")
	// ErrDeviceStandby means the device was skipped because it is spun
	// down. See SMARTSkipStandbyKey.
	ErrDeviceStandby = errors.New("device in standby, skipped")
)

// SMARTOptionKey is the type of the context keys that tune SMART reads.
type SMARTOptionKey string

const (
	// SMARTSkipStandbyKey (bool, default true) skips ATA drives that are
	// in standby, returning ErrDeviceStandby for them. Every SMART read of
	// a sleeping hard disk spins it up, so a collector polling SMART on a
	// schedule would otherwise keep spun-down disks awake for good. The
	// cost of the default is gaps: a host that spins disks down reports no
	// SMART data for them while they sleep. Set it to false to read them
	// anyway, which wakes them. SCSI and NVMe devices are not checked.
	SMARTSkipStandbyKey SMARTOptionKey = "smartSkipStandby"
	// SMARTTimeoutKey (time.Duration, default 5s) is the timeout of each
	// command, passed to the kernel.
	SMARTTimeoutKey SMARTOptionKey = "smartTimeout"
	// SMARTAllowSATProbeKey (bool, default false) allows ATA PASS-THROUGH
	// to SCSI devices whose INQUIRY vendor is not "ATA". Some USB bridges
	// misbehave on unknown commands, so it is off by default.
	SMARTAllowSATProbeKey SMARTOptionKey = "smartAllowSATProbe"
)

const defaultSMARTTimeout = 5 * time.Second

type smartOptions struct {
	skipStandby   bool
	timeout       time.Duration
	allowSATProbe bool
}

func smartOptionsFrom(ctx context.Context) smartOptions {
	o := smartOptions{skipStandby: true, timeout: defaultSMARTTimeout}
	if v, ok := ctx.Value(SMARTSkipStandbyKey).(bool); ok {
		o.skipStandby = v
	}
	if v, ok := ctx.Value(SMARTTimeoutKey).(time.Duration); ok && v > 0 {
		o.timeout = v
	}
	if v, ok := ctx.Value(SMARTAllowSATProbeKey).(bool); ok {
		o.allowSATProbe = v
	}
	return o
}

// SMART returns decoded health data for physical disks, keyed like
// IOCounters. With no names it reads every disk the OS reports.
//
// A device that cannot be read does not fail the call: the map holds every
// device that answered, and the error is a *Warnings listing the others,
// each wrapped with its device name. When nothing could be read and
// something failed, the map is empty and the error says why.
//
// Reading SMART needs root or the platform equivalent on most systems.
// Drives in standby are skipped by default, see SMARTSkipStandbyKey.
//
// Health is derived as follows. ATA: failed when SMART RETURN STATUS
// reports a threshold exceeded, or when a pre-failure attribute is at or
// below its threshold. NVMe has no pass/fail bit; this package defines
// failed as any of Critical Warning bits 0-5, or the Endurance Group
// Critical Warning Summary, being set. SCSI: failed when the
// Informational Exceptions page reports ASC 5Dh (failure prediction
// threshold exceeded).
func SMART(names ...string) (map[string]SMARTStat, error) {
	return SMARTWithContext(context.Background(), names...)
}

// SMARTWithContext is SMART with a context. It reads the devices through
// SMARTRawWithContext and decodes the result. It never reads a device
// itself.
func SMARTWithContext(ctx context.Context, names ...string) (map[string]SMARTStat, error) {
	raw, err := SMARTRawWithContext(ctx, names...)
	ret := make(map[string]SMARTStat, len(raw))
	for k := range raw {
		ret[k] = decodeSMART(raw[k])
	}
	return ret, err
}

// SMARTRaw returns health data as the devices returned it, keyed like
// IOCounters. Errors behave as in SMART.
func SMARTRaw(names ...string) (map[string]SMARTRawStat, error) {
	return SMARTRawWithContext(context.Background(), names...)
}
