// SPDX-License-Identifier: BSD-3-Clause
//go:build windows

package disk

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWinErr(t *testing.T) {
	require.ErrorIs(t, winErr(windows.ERROR_ACCESS_DENIED), os.ErrPermission)
	require.ErrorIs(t, winErr(windows.ERROR_INVALID_FUNCTION), ErrSMARTNotSupported)
	require.ErrorIs(t, winErr(windows.ERROR_NOT_SUPPORTED), ErrSMARTNotSupported)
	require.ErrorIs(t, winErr(windows.ERROR_INVALID_PARAMETER), ErrSMARTNotSupported)
	require.ErrorIs(t, winErr(windows.ERROR_GEN_FAILURE), ErrSMARTNotSupported)
	err := winErr(windows.ERROR_IO_DEVICE)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSMARTNotSupported)
	require.NoError(t, winErr(nil))
}

// fakeWinDriver stands in for the storage driver behind DeviceIoControl.
// It decodes each request with the SDK layouts, written out here apart
// from the encoders, hands the command to a fake device, and writes the
// reply where the driver writes it. A nil device means the driver does
// not handle that IOCTL.
type fakeWinDriver struct {
	ata  *fakeATA
	scsi *fakeSCSI
	nvme *fakeNVMe

	// ataRegs, when set, replaces the output registers of every ATA
	// command.
	ataRegs *ataRegisters
	// propErr fails IOCTL_STORAGE_QUERY_PROPERTY for one property ID.
	propErr map[uint32]error
	// nvmeShort makes the NVMe reply carry fewer bytes than asked.
	nvmeShort bool
	// props answers plain property queries (device descriptor,
	// temperature).
	props map[uint32][]byte

	calls []fakeWinCall
}

type fakeWinCall struct {
	code, prop uint32
}

var fxPtr64 = unsafe.Sizeof(uintptr(0)) == 8

func (f *fakeWinDriver) ioctl(_ windows.Handle, code uint32, in, out []byte) (uint32, error) {
	c := fakeWinCall{code: code}
	if code == winIOCTLStorageQueryProperty && len(in) >= 4 {
		c.prop = binary.LittleEndian.Uint32(in)
	}
	f.calls = append(f.calls, c)
	switch code {
	case 0x0004D02C:
		return f.ataPassThrough(in, out)
	case 0x0004D004:
		return f.scsiPassThrough(in, out)
	case 0x002D1400:
		return f.queryProperty(in, out)
	}
	return 0, windows.ERROR_INVALID_FUNCTION
}

// ATA_PASS_THROUGH_EX: Length 0, AtaFlags 2, DataTransferLength 8,
// TimeOutValue 12, DataBufferOffset 24 (20 on 32-bit), PreviousTaskFile
// 32 (24), CurrentTaskFile 40 (32); 48 bytes (40).
func (f *fakeWinDriver) ataPassThrough(in, out []byte) (uint32, error) {
	if f.ata == nil {
		return 0, windows.ERROR_INVALID_FUNCTION
	}
	le := binary.LittleEndian
	size, bufOff, prevOff, curOff := 48, int(le.Uint64(in[24:])), 32, 40
	if !fxPtr64 {
		size, bufOff, prevOff, curOff = 40, int(le.Uint32(in[20:])), 24, 32
	}
	if int(le.Uint16(in[0:])) != size || le.Uint32(in[12:]) == 0 {
		return 0, windows.ERROR_INVALID_PARAMETER
	}
	flags := le.Uint16(in[2:])
	n := int(le.Uint32(in[8:]))
	if n > 0 && (bufOff < size || bufOff+n > len(out)) {
		return 0, windows.ERROR_INVALID_PARAMETER
	}
	prev, cur := in[prevOff:prevOff+8], in[curOff:curOff+8]
	cmd := ataCommand{
		Features: cur[0],
		Count:    uint16(cur[1]),
		LBA:      uint64(cur[2]) | uint64(cur[3])<<8 | uint64(cur[4])<<16,
		Device:   cur[5],
		Command:  cur[6],
		Protocol: ataNonData,
	}
	if flags&0x08 != 0 {
		cmd.Ext = true
		cmd.Count |= uint16(prev[1]) << 8
		cmd.LBA |= uint64(prev[2])<<24 | uint64(prev[3])<<32 | uint64(prev[4])<<40
	}
	var data []byte
	if flags&0x02 != 0 {
		cmd.Protocol = ataPIOIn
		data = out[bufOff : bufOff+n]
	}
	regs, err := f.ata.execATA(context.Background(), cmd, data)
	if err != nil {
		regs = ataRegisters{Status: 0x51, Error: 0x04} // ERR, ABRT
	}
	if f.ataRegs != nil {
		regs = *f.ataRegs
	}
	o := out[curOff : curOff+8]
	o[0], o[1] = regs.Error, byte(regs.Count)
	o[2], o[3], o[4] = byte(regs.LBA), byte(regs.LBA>>8), byte(regs.LBA>>16)
	o[5], o[6] = regs.Device, regs.Status
	return uint32(size + n), nil
}

// SCSI_PASS_THROUGH: Length 0, ScsiStatus 2, CdbLength 6,
// SenseInfoLength 7, DataIn 8, DataTransferLength 12, TimeOutValue 16,
// DataBufferOffset 24 (20 on 32-bit), SenseInfoOffset 32 (24), Cdb 36
// (28); 56 bytes (44).
func (f *fakeWinDriver) scsiPassThrough(in, out []byte) (uint32, error) {
	if f.scsi == nil {
		return 0, windows.ERROR_INVALID_FUNCTION
	}
	le := binary.LittleEndian
	size, bufOff, senseOff, cdbOff := 56, int(le.Uint64(in[24:])), int(le.Uint32(in[32:])), 36
	if !fxPtr64 {
		size, bufOff, senseOff, cdbOff = 44, int(le.Uint32(in[20:])), int(le.Uint32(in[24:])), 28
	}
	if int(le.Uint16(in[0:])) != size || le.Uint32(in[16:]) == 0 {
		return 0, windows.ERROR_INVALID_PARAMETER
	}
	cdbLen, senseLen, dataIn := int(in[6]), int(in[7]), in[8]
	n := int(le.Uint32(in[12:]))
	if cdbLen == 0 || cdbLen > 16 || senseOff < size || senseOff+senseLen > len(out) ||
		(n > 0 && (dataIn != 1 || bufOff < senseOff+senseLen || bufOff+n > len(out))) {
		return 0, windows.ERROR_INVALID_PARAMETER
	}
	cdb := append([]byte(nil), in[cdbOff:cdbOff+cdbLen]...)
	var data []byte
	if n > 0 {
		data = out[bufOff : bufOff+n]
	}
	res, err := f.scsi.execSCSI(context.Background(), cdb, data)
	if err != nil {
		return 0, windows.ERROR_INVALID_PARAMETER
	}
	out[2] = res.status
	out[7] = byte(copy(out[senseOff:senseOff+senseLen], res.sense))
	return uint32(bufOff + n), nil
}

// STORAGE_PROPERTY_QUERY: PropertyId 0, QueryType 4, then
// STORAGE_PROTOCOL_SPECIFIC_DATA at 8 for the protocol properties:
// ProtocolType 8, DataType 12, ProtocolDataRequestValue 16,
// ProtocolDataOffset 24, ProtocolDataLength 28. The reply is a
// STORAGE_PROTOCOL_DATA_DESCRIPTOR: Version 0, Size 4, the specific data
// header at 8 (the offset counts from there), then the data.
func (f *fakeWinDriver) queryProperty(in, out []byte) (uint32, error) {
	le := binary.LittleEndian
	if len(in) < 8 || le.Uint32(in[4:]) != 0 {
		return 0, windows.ERROR_INVALID_PARAMETER
	}
	prop := le.Uint32(in)
	if err := f.propErr[prop]; err != nil {
		return 0, err
	}
	if prop != 49 && prop != 50 {
		b, ok := f.props[prop]
		if !ok {
			return 0, windows.ERROR_INVALID_FUNCTION
		}
		return uint32(copy(out, b)), nil
	}
	if f.nvme == nil || len(in) < 8+40 || le.Uint32(in[8:]) != 3 || le.Uint32(in[8+16:]) != 40 {
		return 0, windows.ERROR_INVALID_PARAMETER
	}
	dataType, value, n := le.Uint32(in[8+4:]), le.Uint32(in[8+8:]), int(le.Uint32(in[8+20:]))
	if 8+40+n > len(out) {
		return 0, windows.ERROR_INSUFFICIENT_BUFFER
	}
	// The driver builds the admin command itself; for the health log it
	// sets RAE, as the in-box driver does.
	var cmd nvmeAdminCommand
	switch dataType {
	case 1:
		cmd = nvmeAdminCommand{Opcode: nvmeAdminIdentify, CDW10: value}
	case 2:
		cmd = nvmeAdminCommand{Opcode: nvmeAdminGetLogPage, NSID: nvmeNSIDAll, CDW10: value | nvmeRAE | uint32(n/4-1)<<16}
	default:
		return 0, windows.ERROR_INVALID_PARAMETER
	}
	data := make([]byte, n)
	if err := f.nvme.execNVMeAdmin(context.Background(), cmd, data); err != nil {
		return 0, windows.ERROR_IO_DEVICE
	}
	reply := n
	if f.nvmeShort {
		reply = n / 2
	}
	clear(out[:8+40])
	le.PutUint32(out[0:], 48)
	le.PutUint32(out[4:], 48)
	le.PutUint32(out[8:], 3)
	le.PutUint32(out[8+4:], dataType)
	le.PutUint32(out[8+8:], value)
	le.PutUint32(out[8+16:], 40)
	le.PutUint32(out[8+20:], uint32(reply))
	copy(out[8+40:], data[:reply])
	return uint32(8 + 40 + reply), nil
}

func (f *fakeWinDriver) codes() []uint32 {
	var c []uint32
	for _, x := range f.calls {
		c = append(c, x.code)
	}
	return c
}

func (f *fakeWinDriver) props49or50() []uint32 {
	var p []uint32
	for _, x := range f.calls {
		if x.prop == 49 || x.prop == 50 {
			p = append(p, x.prop)
		}
	}
	return p
}

var fxOpts = smartOptions{skipStandby: true, timeout: defaultSMARTTimeout}

func TestWinATATransport(t *testing.T) {
	ctx := context.Background()
	t.Run("read", func(t *testing.T) {
		drv := &fakeWinDriver{ata: newFakeATADrive()}
		r, err := winReadBus(ctx, winBusTypeSATA, 0, drv.ioctl, fxOpts)
		require.NoError(t, err)
		assert.Empty(t, drv.ata.disallowed)
		assert.Equal(t, SMARTProtocolATA, r.Protocol)
		assert.Equal(t, "QEMU HARDDISK", r.Model, "IDENTIFY data copied out of the buffer")
		assert.Equal(t, "QM00001", r.SerialNumber)
		assert.Equal(t, SMARTHealthPassed, r.ATA.ReturnStatus, "RETURN STATUS registers read back")
		assert.Len(t, r.ATA.Attributes, len(fxAttrs))
		assert.NotEmpty(t, r.ATA.DeviceStatistics, "48-bit READ LOG EXT reached the device")
		for _, c := range drv.codes() {
			assert.Equal(t, uint32(0x0004D02C), c, "IOCTL_ATA_PASS_THROUGH only")
		}
	})
	t.Run("failing drive", func(t *testing.T) {
		f := newFakeATADrive()
		f.returnStatus = fxRegsFailed
		r, err := winReadBus(ctx, winBusTypeATA, 0, (&fakeWinDriver{ata: f}).ioctl, fxOpts)
		require.NoError(t, err)
		assert.Equal(t, SMARTHealthFailed, r.ATA.ReturnStatus)
	})
	t.Run("aborted is not supported", func(t *testing.T) {
		drv := &fakeWinDriver{ata: &fakeATA{identifyErr: errFake}}
		_, err := winATA{ioctl: drv.ioctl, timeout: defaultSMARTTimeout}.execATA(ctx, ataCmdIdentify(), make([]byte, 512))
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("error without abort", func(t *testing.T) {
		drv := &fakeWinDriver{ata: newFakeATADrive(), ataRegs: &ataRegisters{Status: 0x51, Error: 0x40}}
		_, err := winATA{ioctl: drv.ioctl, timeout: defaultSMARTTimeout}.execATA(ctx, ataCmdIdentify(), make([]byte, 512))
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("driver error is mapped", func(t *testing.T) {
		drv := &fakeWinDriver{}
		_, err := winATA{ioctl: drv.ioctl, timeout: defaultSMARTTimeout}.execATA(ctx, ataCmdIdentify(), make([]byte, 512))
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("output registers", func(t *testing.T) {
		drv := &fakeWinDriver{ata: newFakeATADrive()}
		regs, err := winATA{ioctl: drv.ioctl, timeout: defaultSMARTTimeout}.execATA(ctx, ataCmdSMARTReturnStatus(), nil)
		require.NoError(t, err)
		assert.Equal(t, fxRegsPassed, regs)
	})
	t.Run("refused before the driver", func(t *testing.T) {
		drv := &fakeWinDriver{ata: newFakeATADrive()}
		enable := ataCommand{Command: 0xB0, Features: 0xD8, LBA: ataSMARTSignature, Protocol: ataNonData}
		_, err := winATA{ioctl: drv.ioctl, timeout: defaultSMARTTimeout}.execATA(ctx, enable, nil)
		require.ErrorIs(t, err, errSMARTCommandNotAllowed)
		assert.Empty(t, drv.calls)
	})
	t.Run("no ATA pass-through falls back to SCSI", func(t *testing.T) {
		// A driver without IOCTL_ATA_PASS_THROUGH that still takes SCSI
		// pass-through, with SAT behind it.
		drv := &fakeWinDriver{scsi: &fakeSCSI{inquiry: buildSCSIInquiry(0, "ATA", "QEMU HARDDISK", "2.5+"), ata: newFakeATADrive()}}
		r, err := winReadBus(ctx, winBusTypeSATA, 0, drv.ioctl, fxOpts)
		require.NoError(t, err)
		assert.Equal(t, SMARTProtocolATA, r.Protocol)
		assert.Equal(t, "QEMU HARDDISK", r.Model)
		codes := drv.codes()
		require.NotEmpty(t, codes)
		assert.Equal(t, uint32(0x0004D02C), codes[0], "ATA pass-through tried first")
		assert.Contains(t, codes, uint32(0x0004D004), "then SCSI pass-through")
	})
	t.Run("hard ATA error does not fall back", func(t *testing.T) {
		drv := &fakeWinDriver{
			ata:     newFakeATADrive(),
			ataRegs: &ataRegisters{Status: 0x51, Error: 0x40},
			scsi:    &fakeSCSI{inquiry: buildSCSIInquiry(0, "ATA", "X", "1")},
		}
		_, err := winReadBus(ctx, winBusTypeSATA, 0, drv.ioctl, fxOpts)
		require.Error(t, err)
		assert.NotContains(t, drv.codes(), uint32(0x0004D004))
	})
}

func TestWinSCSITransport(t *testing.T) {
	ctx := context.Background()
	t.Run("read", func(t *testing.T) {
		drv := &fakeWinDriver{scsi: sasFake()}
		r, err := winReadBus(ctx, winBusTypeSAS, 0, drv.ioctl, fxOpts)
		require.NoError(t, err)
		assert.Empty(t, drv.scsi.disallowed)
		assert.Equal(t, SMARTProtocolSCSI, r.Protocol)
		assert.Equal(t, "SEAGATE ST600MM0006", r.Model, "INQUIRY data copied out of the buffer")
		assert.Equal(t, "S0V3XYZ", r.SerialNumber)
		assert.Len(t, r.SCSI.Parameters, 7)
		for _, c := range drv.codes() {
			assert.Equal(t, uint32(0x0004D004), c, "IOCTL_SCSI_PASS_THROUGH only")
		}
	})
	t.Run("check condition", func(t *testing.T) {
		drv := &fakeWinDriver{scsi: sasFake()}
		res, err := winSCSI{ioctl: drv.ioctl, timeout: defaultSMARTTimeout}.execSCSI(ctx, scsiCDBLogSense(0x30), make([]byte, 64))
		require.NoError(t, err)
		assert.Equal(t, uint8(2), res.status)
		assert.Equal(t, []byte{0x72, 0x05, 0x24, 0x00, 0, 0, 0, 0}, res.sense)
		require.ErrorIs(t, scsiResultErr(res), ErrSMARTNotSupported)
	})
	t.Run("driver error is mapped", func(t *testing.T) {
		_, err := winSCSI{ioctl: (&fakeWinDriver{}).ioctl, timeout: defaultSMARTTimeout}.execSCSI(ctx, scsiCDBInquiry(false, 0, 96), make([]byte, 96))
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("refused before the driver", func(t *testing.T) {
		drv := &fakeWinDriver{scsi: sasFake()}
		logSelect := []byte{0x4C, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		_, err := winSCSI{ioctl: drv.ioctl, timeout: defaultSMARTTimeout}.execSCSI(ctx, logSelect, nil)
		require.ErrorIs(t, err, errSMARTCommandNotAllowed)
		assert.Empty(t, drv.calls)
	})
}

func TestWinNVMeTransport(t *testing.T) {
	ctx := context.Background()
	disk := func() *fakeNVMe {
		return &fakeNVMe{identify: buildNVMeIdentifyController("nvme_card-pd", "SN123", "2"), health: buildNVMeHealth(0, 303, 0)}
	}
	t.Run("adapter property", func(t *testing.T) {
		drv := &fakeWinDriver{nvme: disk()}
		r, err := winReadBus(ctx, winBusTypeNVMe, 0, drv.ioctl, fxOpts)
		require.NoError(t, err)
		assert.Empty(t, drv.nvme.disallowed)
		assert.Equal(t, SMARTProtocolNVMe, r.Protocol)
		assert.Equal(t, "nvme_card-pd", r.Model)
		assert.Equal(t, "SN123", r.SerialNumber)
		assert.Equal(t, uint16(303), r.NVMe.CompositeTemperatureKelvin)
		assert.Equal(t, uint8(97), r.NVMe.AvailableSpare)
		assert.Equal(t, []uint32{49, 49}, drv.props49or50(), "identify and log through StorageAdapterProtocolSpecificProperty")
	})
	t.Run("device property fallback", func(t *testing.T) {
		drv := &fakeWinDriver{nvme: disk(), propErr: map[uint32]error{49: windows.ERROR_INVALID_FUNCTION}}
		r, err := winReadBus(ctx, winBusTypeNVMe, 0, drv.ioctl, fxOpts)
		require.NoError(t, err)
		assert.Equal(t, uint16(303), r.NVMe.CompositeTemperatureKelvin)
		assert.Equal(t, []uint32{49, 50, 49, 50}, drv.props49or50())
	})
	t.Run("both properties fail", func(t *testing.T) {
		drv := &fakeWinDriver{nvme: disk(), propErr: map[uint32]error{49: windows.ERROR_INVALID_FUNCTION, 50: windows.ERROR_NOT_SUPPORTED}}
		_, err := winReadBus(ctx, winBusTypeNVMe, 0, drv.ioctl, fxOpts)
		require.ErrorIs(t, err, ErrSMARTNotSupported)
		require.ErrorIs(t, err, windows.ERROR_NOT_SUPPORTED, "the last error is kept")
	})
	t.Run("short reply", func(t *testing.T) {
		drv := &fakeWinDriver{nvme: disk(), nvmeShort: true}
		err := winNVMe{ioctl: drv.ioctl}.execNVMeAdmin(ctx, nvmeCmdGetHealthLog(), make([]byte, nvmeSMARTLogSize))
		require.ErrorContains(t, err, "256 bytes returned, want 512")
		assert.Equal(t, []uint32{49, 50}, drv.props49or50())
	})
	t.Run("refused before the driver", func(t *testing.T) {
		drv := &fakeWinDriver{nvme: disk()}
		err := winNVMe{ioctl: drv.ioctl}.execNVMeAdmin(ctx, nvmeAdminCommand{Opcode: 0x09}, make([]byte, 512))
		require.ErrorIs(t, err, errSMARTCommandNotAllowed)
		assert.Empty(t, drv.calls)
	})
}

func fxTemperatureDescriptor(celsius int16) []byte {
	b := make([]byte, 24+16)
	binary.LittleEndian.PutUint32(b[0:], 24)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(b)))
	binary.LittleEndian.PutUint16(b[12:], 1)
	binary.LittleEndian.PutUint16(b[26:], uint16(celsius))
	return b
}

func fxDeviceDescriptor(vendor, product, rev, serial string, bus uint32) []byte {
	b := make([]byte, 40, 128)
	le := binary.LittleEndian
	le.PutUint32(b[0:], 40)
	for i, s := range []string{vendor, product, rev, serial} {
		le.PutUint32(b[12+4*i:], uint32(len(b)))
		b = append(b, s...)
		b = append(b, 0)
	}
	le.PutUint32(b[4:], uint32(len(b)))
	le.PutUint32(b[28:], bus)
	return b
}

func TestWinSensorTransport(t *testing.T) {
	t.Run("temperature and descriptor", func(t *testing.T) {
		drv := &fakeWinDriver{props: map[uint32][]byte{
			52: fxTemperatureDescriptor(38),
			0:  fxDeviceDescriptor("NVMe", "nvme_card-pd", "2", "4CEE_4D85.", winBusTypeNVMe),
		}}
		r, err := winReadSensor(0, drv.ioctl)
		require.NoError(t, err)
		assert.Equal(t, SMARTProtocolSensor, r.Protocol)
		assert.Equal(t, SMARTSensorReading{Source: "StorageDeviceTemperatureProperty", TemperatureCelsius: 38}, r.Sensor)
		assert.Equal(t, "NVMe nvme_card-pd", r.Model)
		assert.Equal(t, "4CEE_4D85.", r.SerialNumber)
		assert.Equal(t, "2", r.FirmwareRevision)
	})
	t.Run("no descriptor", func(t *testing.T) {
		drv := &fakeWinDriver{props: map[uint32][]byte{52: fxTemperatureDescriptor(-3)}}
		r, err := winReadSensor(0, drv.ioctl)
		require.NoError(t, err)
		assert.Equal(t, int64(-3), r.Sensor.TemperatureCelsius)
		assert.Empty(t, r.Model)
	})
	t.Run("no temperature property", func(t *testing.T) {
		_, err := winReadSensor(0, (&fakeWinDriver{}).ioctl)
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("no device entry", func(t *testing.T) {
		b := fxTemperatureDescriptor(38)
		binary.LittleEndian.PutUint16(b[24:], 1) // only a sensor with index 1
		_, err := winReadSensor(0, (&fakeWinDriver{props: map[uint32][]byte{52: b}}).ioctl)
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("query bytes", func(t *testing.T) {
		desc := fxDeviceDescriptor("V", "P", "R", "S", winBusTypeSAS)
		drv := &fakeWinDriver{props: map[uint32][]byte{0: desc}}
		b, err := winQueryProperty(0, drv.ioctl, winStorageDeviceProperty, winDescriptorSize)
		require.NoError(t, err)
		assert.Equal(t, desc, b, "only the bytes the driver wrote")
		d, err := winQueryDescriptor(0, drv.ioctl)
		require.NoError(t, err)
		assert.Equal(t, winDeviceDescriptor{vendor: "V", product: "P", revision: "R", serial: "S", busType: winBusTypeSAS}, d)
	})
}

func winIsAdmin() bool {
	var sid *windows.SID
	if err := windows.AllocateAndInitializeSid(&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID, windows.DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sid); err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	ok, err := windows.Token(0).IsMember(sid)
	return err == nil && ok
}

// TestSMARTWindowsHost reads the real disks of the host. As Administrator
// every NVMe disk must be read through the NVMe storage query (the in-box
// driver supports it on every supported Windows), not the sensor
// fallback.
func TestSMARTWindowsHost(t *testing.T) {
	m, err := SMARTWithContext(context.Background())
	var w *Warnings
	if err != nil && !errors.As(err, &w) {
		t.Fatalf("unexpected error type %T: %v", err, err)
	}
	if w != nil {
		for _, e := range w.List {
			t.Logf("warning: %v", e)
		}
	}
	drives := winPhysicalDrives()
	if len(drives) == 0 {
		t.Skip("no physical drives")
	}
	for k, s := range m {
		t.Logf("%s: %s", k, s)
		assert.NotEqual(t, SMARTHealth(""), s.Health)
		if s.Has(SMARTFieldTemperatureCelsius) {
			assert.True(t, s.TemperatureCelsius > -40 && s.TemperatureCelsius < 150, k)
		}
	}
	if !winIsAdmin() {
		return
	}
	explained := 0
	if w != nil {
		explained = len(w.List)
	}
	assert.Equal(t, len(drives), len(m)+explained, "every drive is either read or explained")
	nvme := 0
	for _, d := range drives {
		desc, err := d.descriptor()
		require.NoError(t, err, d.name)
		if desc.busType != winBusTypeNVMe {
			continue
		}
		nvme++
		s, ok := m[d.name]
		require.True(t, ok, "%s missing", d.name)
		assert.Equal(t, SMARTProtocolNVMe, s.Protocol, d.name)
		assert.NotEmpty(t, s.Model, d.name)
		assert.True(t, s.Has(SMARTFieldPowerOnHours), d.name)
	}
	t.Logf("%d NVMe drive(s) checked", nvme)
}

// TestWinSensorHost reads the unprivileged temperature path directly, so
// its result is visible even when the pass-through read succeeds. As
// Administrator, a disk whose health log reports a temperature is checked
// against it: the sensor must answer and agree within 5 C. In CI only
// PhysicalDrive0 is tested: some GitHub-hosted runners have a second NVMe
// disk that fails the temperature query with an I/O device error.
func TestWinSensorHost(t *testing.T) {
	admin := winIsAdmin()
	checked := 0
	for _, d := range winPhysicalDrives() {
		if os.Getenv("CI") != "" && d.name != "PhysicalDrive0" {
			continue
		}
		desc, err := d.descriptor()
		require.NoError(t, err, d.name)
		r, err := d.sensor(context.Background(), smartOptions{})
		if err != nil {
			t.Logf("%s (bus type %d): sensor: %v", d.name, desc.busType, err)
		} else {
			t.Logf("%s (bus type %d): sensor %d C", d.name, desc.busType, r.Sensor.TemperatureCelsius)
			assert.Equal(t, SMARTProtocolSensor, r.Protocol)
			assert.True(t, r.Sensor.TemperatureCelsius > -40 && r.Sensor.TemperatureCelsius < 150)
		}
		if !admin || desc.busType != winBusTypeNVMe {
			continue
		}
		full, ferr := d.read(context.Background(), smartOptionsFrom(context.Background()))
		if ferr != nil || full.NVMe.CompositeTemperatureKelvin == 0 {
			continue
		}
		checked++
		ref := int64(full.NVMe.CompositeTemperatureKelvin) - 273
		require.NoError(t, err, "%s: health log reports %d C but the sensor failed", d.name, ref)
		assert.InDelta(t, ref, r.Sensor.TemperatureCelsius, 5, d.name)
	}
	t.Logf("%d drive(s) cross-checked against the health log", checked)
}
