// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSCSICDBBuilders(t *testing.T) {
	assert.Equal(t, []byte{0x12, 0, 0, 0, 96, 0}, scsiCDBInquiry(false, 0, 96))
	assert.Equal(t, []byte{0x12, 1, 0x80, 0, 252, 0}, scsiCDBInquiry(true, 0x80, 252))
	// LOG SENSE: PPC=0, SP=0, PC=01b (cumulative) in bits 7:6 of byte 2.
	assert.Equal(t, []byte{0x4D, 0, 0x6F, 0, 0, 0, 0, 0x04, 0x00, 0}, scsiCDBLogSense(0x2F))
	assert.Equal(t, []byte{0x4D, 0, 0x40, 0, 0, 0, 0, 0x04, 0x00, 0}, scsiCDBLogSense(0x00))
}

func TestSCSICDBAllowlist(t *testing.T) {
	allowed := [][]byte{
		scsiCDBInquiry(false, 0, 96),
		scsiCDBInquiry(true, 0x80, 252),
		scsiCDBLogSense(0x0D),
		satPT16(ataCmdIdentify(), false),
		satPT16(ataCmdSMARTReturnStatus(), true),
	}
	for _, c := range allowed {
		require.NoError(t, checkSCSICDBAllowed(c), "% x", c)
	}
	denied := [][]byte{
		{0x4D, 0x01, 0x6F, 0, 0, 0, 0, 4, 0, 0},                                 // LOG SENSE with SP
		{0x4D, 0x02, 0x6F, 0, 0, 0, 0, 4, 0, 0},                                 // LOG SENSE with PPC
		{0x4D, 0, 0x2F, 0, 0, 0, 0, 4, 0, 0},                                    // PC=00b threshold values
		{0x4C, 0x02, 0x40, 0, 0, 0, 0, 0, 0, 0},                                 // LOG SELECT
		{0x1D, 0x04, 0, 0, 0, 0},                                                // SEND DIAGNOSTIC
		{0x15, 0x10, 0, 0, 0x18, 0},                                             // MODE SELECT(6)
		{0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0},                                       // WRITE(10)
		{0x12, 0x02, 0, 0, 96, 0},                                               // INQUIRY with obsolete CMDDT bit
		{0xA1, 0x08, 0x0E, 0, 1, 0, 0, 0, 0xEC, 0, 0, 0},                        // ATA PASS-THROUGH(12)
		satPT16(ataCommand{Command: 0xB0, Features: 0xD8, LBA: 0xC24F00}, true), // SMART ENABLE
		{0x85},
		{},
	}
	for _, c := range denied {
		require.Error(t, checkSCSICDBAllowed(c), "% x", c)
	}
}

func TestParseSCSIInquiry(t *testing.T) {
	q, err := parseSCSIInquiry(buildSCSIInquiry(0x00, "SEAGATE", "ST600MM0006", "0003"))
	require.NoError(t, err)
	assert.Equal(t, scsiInquiry{peripheralType: 0, vendor: "SEAGATE", product: "ST600MM0006", revision: "0003"}, q)

	q, err = parseSCSIInquiry(buildSCSIInquiry(0x25, "ATA", "x", "y"))
	require.NoError(t, err)
	assert.Equal(t, uint8(0x05), q.peripheralType, "qualifier bits masked off")

	_, err = parseSCSIInquiry(make([]byte, 20))
	require.Error(t, err)

	s, err := parseSCSIVPDSerial(buildSCSIVPDSerial("  Z1Z2Z3  "))
	require.NoError(t, err)
	assert.Equal(t, "Z1Z2Z3", s)
	_, err = parseSCSIVPDSerial([]byte{0, 0x83, 0, 0})
	require.Error(t, err, "wrong page")
	_, err = parseSCSIVPDSerial([]byte{0, 0x80, 0, 40, 'a'})
	require.Error(t, err, "truncated")
}

func TestParseSCSILogPages(t *testing.T) {
	pages, err := parseSCSISupportedPages(buildSCSISupportedPages([]uint8{0x00, 0x02, 0x0D, 0x2F}))
	require.NoError(t, err)
	assert.Equal(t, []uint8{0x00, 0x02, 0x0D, 0x2F}, pages)

	b := buildSCSILogPage(0x0D, []fxParam{
		{code: 0x0000, control: 0x03, data: []byte{0, 38}},
		{code: 0x0001, control: 0x03, data: []byte{0, 60}},
		{code: 0x8001, control: 0x03, data: []byte{1, 2, 3, 4, 5, 6, 7}}, // vendor, odd length
	})
	page, params, err := parseSCSILogPage(b)
	require.NoError(t, err)
	assert.Equal(t, uint8(0x0D), page)
	assert.Equal(t, []SCSILogParameter{
		{Page: 0x0D, Code: 0x0000, Control: 0x03, Data: []byte{0, 38}},
		{Page: 0x0D, Code: 0x0001, Control: 0x03, Data: []byte{0, 60}},
		{Page: 0x0D, Code: 0x8001, Control: 0x03, Data: []byte{1, 2, 3, 4, 5, 6, 7}},
	}, params)

	t.Run("page length beyond buffer", func(t *testing.T) {
		bad := append([]byte(nil), b...)
		bad[3] += 10
		_, _, err := parseSCSILogPage(bad)
		require.Error(t, err)
	})
	t.Run("parameter length beyond page", func(t *testing.T) {
		bad := append([]byte(nil), b...)
		bad[4+3] = 200
		_, _, err := parseSCSILogPage(bad)
		require.Error(t, err)
	})
	t.Run("short header", func(t *testing.T) {
		_, _, err := parseSCSILogPage([]byte{0x0D, 0})
		require.Error(t, err)
	})
}

func TestSCSISense(t *testing.T) {
	k, asc, ascq, ok := scsiSense([]byte{0x72, 0x05, 0x24, 0x01, 0, 0, 0, 0})
	require.True(t, ok)
	assert.Equal(t, []uint8{5, 0x24, 1}, []uint8{k, asc, ascq})
	k, asc, ascq, ok = scsiSense(fixedSense(0x06, 0x29, 0x00, ataRegisters{}))
	require.True(t, ok)
	assert.Equal(t, []uint8{6, 0x29, 0}, []uint8{k, asc, ascq})
	_, _, _, ok = scsiSense([]byte{0x00})
	assert.False(t, ok)

	require.NoError(t, scsiResultErr(scsiResult{}))
	require.NoError(t, scsiResultErr(scsiResult{status: 2, sense: []byte{0x72, 0x01, 0, 0x1D, 0, 0, 0, 0}}))
	require.ErrorIs(t, scsiResultErr(scsiResult{status: 2, sense: []byte{0x72, 0x05, 0x20, 0, 0, 0, 0, 0}}), ErrSMARTNotSupported)
	require.Error(t, scsiResultErr(scsiResult{status: 2, sense: []byte{0x72, 0x02, 0x04, 0x02, 0, 0, 0, 0}}))
	require.Error(t, scsiResultErr(scsiResult{status: 0x08}))
	require.Error(t, scsiResultErr(scsiResult{status: 2}))
}

func sasFake() *fakeSCSI {
	return &fakeSCSI{
		inquiry: buildSCSIInquiry(0, "SEAGATE", "ST600MM0006", "0003"),
		serial:  buildSCSIVPDSerial("S0V3XYZ"),
		pages: map[uint8][]byte{
			0x00: buildSCSISupportedPages([]uint8{0x00, 0x02, 0x03, 0x05, 0x0D, 0x0E, 0x15, 0x2F}),
			0x02: buildSCSILogPage(0x02, []fxParam{{code: 6, data: []byte{0, 0, 0, 1}}}),
			0x03: buildSCSILogPage(0x03, []fxParam{{code: 6, data: []byte{0, 0, 0, 2}}}),
			0x05: buildSCSILogPage(0x05, []fxParam{{code: 6, data: []byte{0, 0, 0, 3}}}),
			0x0D: buildSCSILogPage(0x0D, []fxParam{{code: 0, data: []byte{0, 38}}}),
			0x0E: buildSCSILogPage(0x0E, []fxParam{{code: 4, data: []byte{0, 0, 0, 77}}}),
			0x15: buildSCSILogPage(0x15, []fxParam{{code: 0, data: []byte{0, 0, 0x0E, 0x10, 0, 0, 0, 0}}}),
			0x2F: buildSCSILogPage(0x2F, []fxParam{{code: 0, data: []byte{0, 0, 38}}}),
		},
	}
}

func TestReadSCSIDevice(t *testing.T) {
	opts := smartOptions{skipStandby: true}
	t.Run("sas", func(t *testing.T) {
		f := sasFake()
		r, err := readSCSIDevice(context.Background(), f, opts)
		require.NoError(t, err)
		assert.Empty(t, f.disallowed)
		assert.Equal(t, SMARTProtocolSCSI, r.Protocol)
		assert.Equal(t, "SEAGATE ST600MM0006", r.Model)
		assert.Equal(t, "S0V3XYZ", r.SerialNumber)
		assert.Equal(t, "0003", r.FirmwareRevision)
		assert.Equal(t, []uint8{0x00, 0x02, 0x03, 0x05, 0x0D, 0x0E, 0x15, 0x2F}, r.SCSI.SupportedPages)
		assert.Len(t, r.SCSI.Parameters, 7)
		for _, cdb := range f.sent {
			assert.NotEqual(t, uint8(0x85), cdb[0], "no ATA PASS-THROUGH to a non-ATA vendor by default")
		}
	})
	t.Run("ata vendor goes through SAT", func(t *testing.T) {
		f := &fakeSCSI{inquiry: buildSCSIInquiry(0, "ATA", "QEMU HARDDISK", "2.5+"), ata: newFakeATADrive()}
		r, err := readSCSIDevice(context.Background(), f, opts)
		require.NoError(t, err)
		assert.Equal(t, SMARTProtocolATA, r.Protocol)
		assert.Equal(t, "QEMU HARDDISK", r.Model)
	})
	t.Run("sat probe on non-ATA vendor when allowed", func(t *testing.T) {
		f := &fakeSCSI{inquiry: buildSCSIInquiry(0, "JMicron", "Generic", "0508"), ata: newFakeATADrive(), logErr: true}
		o := opts
		o.allowSATProbe = true
		r, err := readSCSIDevice(context.Background(), f, o)
		require.NoError(t, err)
		assert.Equal(t, SMARTProtocolATA, r.Protocol)
	})
	t.Run("sat probe failure falls back to LOG SENSE", func(t *testing.T) {
		f := sasFake()
		o := opts
		o.allowSATProbe = true
		r, err := readSCSIDevice(context.Background(), f, o)
		require.NoError(t, err)
		assert.Equal(t, SMARTProtocolSCSI, r.Protocol)
	})
	t.Run("optical skipped", func(t *testing.T) {
		f := &fakeSCSI{inquiry: buildSCSIInquiry(0x05, "QEMU", "QEMU DVD-ROM", "2.5+")}
		_, err := readSCSIDevice(context.Background(), f, opts)
		require.ErrorIs(t, err, ErrSMARTNotSupported)
		assert.Len(t, f.sent, 1)
	})
	t.Run("no LOG SENSE", func(t *testing.T) {
		f := &fakeSCSI{inquiry: buildSCSIInquiry(0, "QEMU", "QEMU HARDDISK", "2.5+"), logErr: true}
		_, err := readSCSIDevice(context.Background(), f, opts)
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("no health pages", func(t *testing.T) {
		f := &fakeSCSI{
			inquiry: buildSCSIInquiry(0, "Google", "PersistentDisk", "1"),
			pages:   map[uint8][]byte{0x00: buildSCSISupportedPages([]uint8{0x00})},
		}
		_, err := readSCSIDevice(context.Background(), f, opts)
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("inquiry failure", func(t *testing.T) {
		_, err := readSCSIDevice(context.Background(), errSCSI{}, opts)
		require.ErrorIs(t, err, errFake)
	})
}
