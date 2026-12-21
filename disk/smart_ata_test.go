// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestATACommandBuilders(t *testing.T) {
	// Expected CDBs worked out by hand from SAT-4 ATA PASS-THROUGH(16)
	// (opcode 85h) and the ACS command definitions. Byte 1 holds the
	// protocol (3 non-data, 4 PIO data-in) and EXTEND; byte 2 holds
	// CK_COND, T_DIR, BYT_BLOK and T_LENGTH.
	tests := []struct {
		name   string
		cmd    ataCommand
		ckCond bool
		want   []byte
	}{
		{
			"identify", ataCmdIdentify(), false,
			[]byte{0x85, 0x08, 0x0E, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0xEC, 0},
		},
		{
			"smart read data", ataCmdSMARTReadData(), false,
			[]byte{0x85, 0x08, 0x0E, 0, 0xD0, 0, 1, 0, 0, 0, 0x4F, 0, 0xC2, 0, 0xB0, 0},
		},
		{
			"smart read thresholds", ataCmdSMARTReadThresholds(), false,
			[]byte{0x85, 0x08, 0x0E, 0, 0xD1, 0, 1, 0, 0, 0, 0x4F, 0, 0xC2, 0, 0xB0, 0},
		},
		{
			"smart return status", ataCmdSMARTReturnStatus(), true,
			[]byte{0x85, 0x06, 0x20, 0, 0xDA, 0, 0, 0, 0, 0, 0x4F, 0, 0xC2, 0, 0xB0, 0},
		},
		{
			"check power mode", ataCmdCheckPowerMode(), true,
			[]byte{0x85, 0x06, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xE5, 0},
		},
		{
			"read log ext devstat page 1", ataCmdReadLogExt(1), false,
			[]byte{0x85, 0x09, 0x0E, 0, 0, 0, 1, 0, 0x04, 0, 0x01, 0, 0, 0x40, 0x2F, 0},
		},
		{
			"smart read log devstat 8 pages", ataCmdSMARTReadLog(8), false,
			[]byte{0x85, 0x08, 0x0E, 0, 0xD5, 0, 8, 0, 0x04, 0, 0x4F, 0, 0xC2, 0, 0xB0, 0},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := satPT16(tt.cmd, tt.ckCond)
			assert.Equal(t, hex.EncodeToString(tt.want), hex.EncodeToString(got))
			back, ok := ataCommandFromPT16(got)
			require.True(t, ok)
			assert.Equal(t, tt.cmd, back)
		})
	}
}

func TestATACommandAllowlist(t *testing.T) {
	allowed := []ataCommand{
		ataCmdIdentify(), ataCmdCheckPowerMode(), ataCmdSMARTReturnStatus(),
		ataCmdSMARTReadData(), ataCmdSMARTReadThresholds(),
		ataCmdReadLogExt(0), ataCmdReadLogExt(7), ataCmdSMARTReadLog(8),
	}
	for _, c := range allowed {
		require.NoError(t, c.checkAllowed(), "%+v", c)
	}
	smart := func(feature uint8) ataCommand {
		return ataCommand{Command: 0xB0, Features: feature, LBA: 0xC24F00, Protocol: ataNonData}
	}
	denied := []ataCommand{
		smart(0xD8),                     // SMART ENABLE OPERATIONS
		smart(0xD9),                     // SMART DISABLE OPERATIONS
		smart(0xD4),                     // SMART EXECUTE OFF-LINE IMMEDIATE
		smart(0xD2),                     // SMART ATTRIBUTE AUTOSAVE
		smart(0xD6),                     // SMART WRITE LOG
		{Command: 0xEF, Features: 0x02}, // SET FEATURES
		{Command: 0x3F, LBA: 0x04, Count: 1, Ext: true},                     // WRITE LOG EXT
		{Command: 0x2F, LBA: 0x80, Count: 1, Ext: true, Protocol: ataPIOIn}, // other log
		{Command: 0xB0, Features: 0xD0, LBA: 0, Protocol: ataPIOIn},         // missing 4Fh/C2h
		{Command: 0xE0}, // STANDBY IMMEDIATE
		{Command: 0x25, Ext: true, Protocol: ataPIOIn}, // READ DMA EXT
		{Command: 0xEC, Protocol: ataNonData},          // IDENTIFY with the wrong protocol
	}
	for _, c := range denied {
		require.Error(t, c.checkAllowed(), "%+v", c)
	}
}

func TestParseATAIdentify(t *testing.T) {
	b := buildATAIdentify(fxIdentify{
		model: "QEMU HARDDISK", serial: "QM00001", firmware: "2.5+",
		smartSupported: true, smartEnabled: true, gpl: true, sectorSizeBytes: 4096, checksum: true,
	})
	id, err := parseATAIdentify(b)
	require.NoError(t, err)
	assert.Equal(t, "QEMU HARDDISK", id.model)
	assert.Equal(t, "QM00001", id.serial)
	assert.Equal(t, "2.5+", id.firmware)
	assert.True(t, id.smartSupported)
	assert.True(t, id.smartEnabled)
	assert.True(t, id.gpl)
	assert.Equal(t, uint32(4096), id.logicalSectorSize)

	b = buildATAIdentify(fxIdentify{model: "X", smartSupported: true})
	id, err = parseATAIdentify(b)
	require.NoError(t, err)
	assert.False(t, id.smartEnabled)
	assert.False(t, id.gpl)
	assert.Equal(t, uint32(512), id.logicalSectorSize)

	// Words 83/84/87 without the 01b validity pattern: feature bits are
	// not trusted.
	b = buildATAIdentify(fxIdentify{model: "X", smartSupported: true, smartEnabled: true, gpl: true})
	b[84*2+1] = 0
	b[87*2+1] = 0
	id, err = parseATAIdentify(b)
	require.NoError(t, err)
	assert.False(t, id.gpl)

	b = buildATAIdentify(fxIdentify{model: "X", checksum: true})
	b[100] ^= 0xFF
	_, err = parseATAIdentify(b)
	require.Error(t, err)

	_, err = parseATAIdentify(make([]byte, 100))
	require.Error(t, err)
}

func TestParseATAIdentifyWWNAndRotation(t *testing.T) {
	const wwn = 0x5000_C500_1234_5678
	build := func(edit func(b []byte)) []byte {
		b := buildATAIdentify(fxIdentify{model: "X", wwn: wwn, rotationRate: 7200})
		if edit != nil {
			edit(b)
		}
		return b
	}
	word := func(i int, v uint16) func([]byte) {
		return func(b []byte) { b[i*2], b[i*2+1] = byte(v), byte(v>>8) }
	}
	tests := []struct {
		name string
		edit func(b []byte)
		want string
	}{
		{"valid", nil, "5000c50012345678"},
		{"word 84 bit 8 clear", word(84, 0x4000), ""},
		{"word 87 bit 8 clear", word(87, 0x4000), ""},
		{"word 84 not valid", word(84, 0x0100), ""},
		{"word 87 not valid", word(87, 0xC100), ""},
		{"NAA 6", word(108, 0x6000), ""},
		{"all zero", func(b []byte) { clear(b[216:224]) }, ""},
		{"all ones", func(b []byte) {
			for i := 216; i < 224; i++ {
				b[i] = 0xFF
			}
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, err := parseATAIdentify(build(tt.edit))
			require.NoError(t, err)
			assert.Equal(t, tt.want, id.wwn)
			assert.Equal(t, uint16(7200), id.rotationRate)
		})
	}
}

func TestATAParsersShortBuffers(t *testing.T) {
	id := buildATAIdentify(fxIdentify{model: "X", wwn: 0x5000_C500_1234_5678, rotationRate: 7200})
	data := buildATASMARTData(fxAttrs)
	assert.NotPanics(t, func() {
		for n := 0; n < 512; n++ {
			_, err := parseATAIdentify(id[:n:n])
			require.Error(t, err, "IDENTIFY, %d bytes", n)
			_, err = parseATASMARTData(data[:n:n])
			require.Error(t, err, "SMART READ DATA, %d bytes", n)
		}
	})
}

var fxAttrs = []fxAttr{
	{id: 1, flags: 0x000F, value: 100, worst: 100, raw: 0x0000_0012_3456_7890 & (1<<48 - 1)},
	{id: 5, flags: 0x0033, value: 100, worst: 100, raw: 0},
	{id: 9, flags: 0x0032, value: 99, worst: 99, raw: 12345},
	{id: 12, flags: 0x0032, value: 99, worst: 99, raw: 42},
	{id: 187, flags: 0x0032, value: 100, worst: 100, raw: 1},
	{id: 188, flags: 0x0032, value: 100, worst: 100, raw: 0},
	{id: 194, flags: 0x0022, value: 64, worst: 50, raw: 0x0000_0032_0014_0024}, // 36 C, min/max packed above
	{id: 197, flags: 0x0012, value: 100, worst: 100, raw: 2},
	{id: 198, flags: 0x0010, value: 100, worst: 100, raw: 3},
	{id: 199, flags: 0x003E, value: 200, worst: 200, raw: 4},
}

func TestParseATASMARTData(t *testing.T) {
	b := buildATASMARTData(fxAttrs)
	attrs, err := parseATASMARTData(b)
	require.NoError(t, err)
	require.Len(t, attrs, len(fxAttrs))
	for i, a := range fxAttrs {
		assert.Equal(t, a.id, attrs[i].ID)
		assert.Equal(t, a.flags, attrs[i].Flags)
		assert.Equal(t, a.value, attrs[i].Value)
		assert.Equal(t, a.worst, attrs[i].Worst)
		assert.Equal(t, a.raw, attrs[i].Raw)
		assert.False(t, attrs[i].HasThreshold)
	}
	assert.True(t, attrs[1].IsPrefailure())
	assert.False(t, attrs[2].IsPrefailure())

	t.Run("reserved byte kept apart from raw", func(t *testing.T) {
		attrs, err := parseATASMARTData(buildATASMARTData([]fxAttr{{id: 1, raw: 0xFFFF_0000_0001, reserved: 0xAB}}))
		require.NoError(t, err)
		assert.Equal(t, uint64(0xFFFF_0000_0001), attrs[0].Raw)
		assert.Equal(t, uint8(0xAB), attrs[0].Reserved)
	})
	t.Run("bad checksum", func(t *testing.T) {
		b := buildATASMARTData(fxAttrs)
		b[511]++
		_, err := parseATASMARTData(b)
		require.Error(t, err)
	})
	t.Run("zero ID entries skipped", func(t *testing.T) {
		b := buildATASMARTData([]fxAttr{{id: 5, value: 100}, {id: 0, value: 7}, {id: 9, value: 99}})
		attrs, err := parseATASMARTData(b)
		require.NoError(t, err)
		require.Len(t, attrs, 2)
		assert.Equal(t, uint8(9), attrs[1].ID)
	})
	t.Run("all zero", func(t *testing.T) {
		b := buildATASMARTData(nil)
		attrs, err := parseATASMARTData(b)
		require.NoError(t, err)
		assert.Empty(t, attrs)
	})
	t.Run("short", func(t *testing.T) {
		_, err := parseATASMARTData(make([]byte, 511))
		require.Error(t, err)
	})
}

func TestApplyATAThresholds(t *testing.T) {
	attrs, err := parseATASMARTData(buildATASMARTData([]fxAttr{
		{id: 5, flags: 1, value: 36},
		{id: 9, flags: 0, value: 50},
		{id: 194, flags: 0, value: 20},
		{id: 197, flags: 0, value: 100},
	}))
	require.NoError(t, err)
	th := buildATAThresholds(map[uint8]uint8{5: 36, 9: 0, 194: 19}, []uint8{5, 9, 194})
	require.NoError(t, applyATAThresholds(attrs, th))

	assert.True(t, attrs[0].HasThreshold)
	assert.Equal(t, uint8(36), attrs[0].Threshold)
	assert.True(t, attrs[0].IsFailingNow(), "value equal to threshold is failing")
	assert.True(t, attrs[1].HasThreshold)
	assert.False(t, attrs[1].IsFailingNow(), "threshold 0 never fails")
	assert.False(t, attrs[2].IsFailingNow())
	assert.False(t, attrs[3].HasThreshold, "no entry for 197")

	bad := buildATAThresholds(map[uint8]uint8{5: 1}, []uint8{5})
	bad[511]++
	require.Error(t, applyATAThresholds(attrs, bad))
}

func TestParseATADeviceStatistics(t *testing.T) {
	list, err := parseATADevStatPageList(buildATADevStatList([]uint8{0, 1, 3, 4, 5, 6, 7}))
	require.NoError(t, err)
	assert.Equal(t, []uint8{0, 1, 3, 4, 5, 6, 7}, list)

	p := buildATADevStatPage(1, []fxDevStat{
		{offset: 8, flags: fxDSSupported | fxDSValid, value: 77},
		{offset: 16, flags: fxDSSupported, value: 999}, // supported, not valid
		{offset: 24, flags: 0, value: 5},               // not supported: left out
		{offset: 40, flags: fxDSSupported | fxDSValid | 0x20, value: 1 << 40},
	})
	stats, err := parseATADevStatPage(p, 1)
	require.NoError(t, err)
	require.Len(t, stats, 3)
	assert.Equal(t, ATADeviceStatistic{Page: 1, Offset: 8, Flags: 0xC0, Value: 77}, stats[0])
	assert.False(t, stats[1].Valid())
	assert.True(t, stats[2].Valid())
	assert.Equal(t, uint64(1<<40), stats[2].Value)

	_, err = parseATADevStatPage(p, 3)
	require.Error(t, err, "page number mismatch")
	_, err = parseATADevStatPage(p[:100], 1)
	require.Error(t, err)
}

func TestATAReturnStatus(t *testing.T) {
	assert.Equal(t, SMARTHealthPassed, ataReturnStatus(fxRegsPassed))
	assert.Equal(t, SMARTHealthFailed, ataReturnStatus(fxRegsFailed))
	assert.Equal(t, SMARTHealthUnknown, ataReturnStatus(ataRegisters{LBA: 0x123400}))
}

func TestParseSATSense(t *testing.T) {
	want := ataRegisters{Error: 0, Status: 0x50, Device: 0x40, Count: 0xFF, LBA: 0xC24F00}
	got, ok := parseSATSense(descSense(0x01, want))
	require.True(t, ok)
	assert.Equal(t, want, got)

	got, ok = parseSATSense(fixedSense(0x01, 0x00, 0x1D, want))
	require.True(t, ok)
	assert.Equal(t, want, got)

	// Descriptor sense without an ATA Status Return descriptor.
	_, ok = parseSATSense([]byte{0x72, 0x05, 0x20, 0x00, 0, 0, 0, 0})
	assert.False(t, ok)
	// Fixed sense that is not ATA PASS-THROUGH information.
	_, ok = parseSATSense(fixedSense(0x05, 0x24, 0x00, want))
	assert.False(t, ok)
	_, ok = parseSATSense(nil)
	assert.False(t, ok)
	_, ok = parseSATSense([]byte{0x72, 0x01, 0, 0x1D, 0, 0, 0, 14, 0x09, 0x0C})
	assert.False(t, ok, "truncated descriptor")
}

func newFakeATADrive() *fakeATA {
	return &fakeATA{
		identify: buildATAIdentify(fxIdentify{
			model: "QEMU HARDDISK", serial: "QM00001", firmware: "2.5+",
			smartSupported: true, smartEnabled: true, gpl: true,
			wwn: 0x5001_4EE0_1234_5678, rotationRate: 5400,
		}),
		smartData:    buildATASMARTData(fxAttrs),
		thresholds:   buildATAThresholds(map[uint8]uint8{1: 6, 5: 36}, []uint8{1, 5}),
		returnStatus: fxRegsPassed,
		powerMode:    0xFF,
		devstat: map[uint8][]byte{
			0: buildATADevStatList([]uint8{0, 1, 5}),
			1: buildATADevStatPage(1, []fxDevStat{{offset: 16, flags: 0xC0, value: 777}}),
			5: buildATADevStatPage(5, []fxDevStat{{offset: 8, flags: 0xC0, value: 41}}),
		},
	}
}

func TestReadATA(t *testing.T) {
	opts := smartOptions{skipStandby: true, timeout: defaultSMARTTimeout}
	t.Run("full", func(t *testing.T) {
		f := newFakeATADrive()
		r, err := readATA(context.Background(), f, opts)
		require.NoError(t, err)
		assert.Empty(t, f.disallowed)
		assert.Equal(t, SMARTProtocolATA, r.Protocol)
		assert.Equal(t, "QEMU HARDDISK", r.Model)
		assert.Equal(t, "QM00001", r.SerialNumber)
		assert.Equal(t, "2.5+", r.FirmwareRevision)
		assert.True(t, r.ATA.SMARTSupported)
		assert.True(t, r.ATA.SMARTEnabled)
		assert.Equal(t, SMARTHealthPassed, r.ATA.ReturnStatus)
		assert.Equal(t, uint32(512), r.ATA.LogicalSectorSize)
		assert.Equal(t, "50014ee012345678", r.ATA.WWN)
		assert.Equal(t, uint16(5400), r.ATA.RotationRate)
		assert.Equal(t, uint16(0x0010), r.ATA.StructureVersion)
		require.Len(t, r.ATA.Attributes, len(fxAttrs))
		assert.True(t, r.ATA.Attributes[0].HasThreshold)
		assert.Equal(t, []ATADeviceStatistic{
			{Page: 1, Offset: 16, Flags: 0xC0, Value: 777},
			{Page: 5, Offset: 8, Flags: 0xC0, Value: 41},
		}, r.ATA.DeviceStatistics)
		assert.Equal(t, uint8(0xE5), f.sent[1].Command, "power mode checked before any SMART command")
	})
	t.Run("devstats through SMART READ LOG when 48-bit commands fail", func(t *testing.T) {
		f := newFakeATADrive()
		f.extUnsupported = true
		r, err := readATA(context.Background(), f, opts)
		require.NoError(t, err)
		assert.Equal(t, []ATADeviceStatistic{
			{Page: 1, Offset: 16, Flags: 0xC0, Value: 777},
			{Page: 5, Offset: 8, Flags: 0xC0, Value: 41},
		}, r.ATA.DeviceStatistics)
	})
	t.Run("standby skipped", func(t *testing.T) {
		f := newFakeATADrive()
		f.powerMode = 0x00
		_, err := readATA(context.Background(), f, opts)
		require.ErrorIs(t, err, ErrDeviceStandby)
		for _, c := range f.sent {
			assert.NotEqual(t, uint8(0xB0), c.Command, "no SMART command to a sleeping drive")
		}
	})
	t.Run("standby read when skip is off", func(t *testing.T) {
		f := newFakeATADrive()
		f.powerMode = 0x00
		o := opts
		o.skipStandby = false
		_, err := readATA(context.Background(), f, o)
		require.NoError(t, err)
		for _, c := range f.sent {
			assert.NotEqual(t, uint8(0xE5), c.Command)
		}
	})
	t.Run("not supported", func(t *testing.T) {
		f := newFakeATADrive()
		f.identify = buildATAIdentify(fxIdentify{model: "X"})
		_, err := readATA(context.Background(), f, opts)
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("disabled is reported, never enabled", func(t *testing.T) {
		f := newFakeATADrive()
		f.identify = buildATAIdentify(fxIdentify{model: "X", smartSupported: true})
		_, err := readATA(context.Background(), f, opts)
		require.ErrorIs(t, err, ErrSMARTDisabled)
		assert.Empty(t, f.disallowed)
	})
	t.Run("return status unavailable", func(t *testing.T) {
		f := newFakeATADrive()
		f.returnErr = errFake
		r, err := readATA(context.Background(), f, opts)
		require.NoError(t, err)
		assert.Equal(t, SMARTHealthUnknown, r.ATA.ReturnStatus)
	})
	t.Run("thresholds and devstats optional", func(t *testing.T) {
		f := newFakeATADrive()
		f.thresholds = nil
		f.devstatErr = errFake
		r, err := readATA(context.Background(), f, opts)
		require.NoError(t, err)
		assert.False(t, r.ATA.Attributes[0].HasThreshold)
		assert.Empty(t, r.ATA.DeviceStatistics)
	})
	t.Run("no GPL uses SMART READ LOG", func(t *testing.T) {
		f := newFakeATADrive()
		f.identify = buildATAIdentify(fxIdentify{model: "X", smartSupported: true, smartEnabled: true})
		r, err := readATA(context.Background(), f, opts)
		require.NoError(t, err)
		require.Len(t, r.ATA.DeviceStatistics, 2)
		for _, c := range f.sent {
			assert.NotEqual(t, uint8(0x2F), c.Command)
		}
	})
	t.Run("read data failure fails the device", func(t *testing.T) {
		f := newFakeATADrive()
		f.smartDataErr = errFake
		_, err := readATA(context.Background(), f, opts)
		require.ErrorIs(t, err, errFake)
	})
	t.Run("identify failure", func(t *testing.T) {
		f := newFakeATADrive()
		f.identifyErr = errFake
		_, err := readATA(context.Background(), f, opts)
		require.ErrorIs(t, err, errFake)
	})
}

func TestSATDevice(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		drive := newFakeATADrive()
		drive.returnStatus = fxRegsFailed
		s := &fakeSCSI{ata: drive, fixedSense: fixed}
		r, err := readATA(context.Background(), satDevice{dev: s}, smartOptions{skipStandby: true})
		require.NoError(t, err)
		assert.Equal(t, SMARTHealthFailed, r.ATA.ReturnStatus, "fixed sense %v", fixed)
		assert.Empty(t, s.disallowed)
		for _, cdb := range s.sent {
			assert.Equal(t, uint8(0x85), cdb[0], "only ATA PASS-THROUGH(16) is used")
		}
	}

	t.Run("aborted command", func(t *testing.T) {
		drive := newFakeATADrive()
		drive.identifyErr = errFake
		_, err := readATA(context.Background(), satDevice{dev: &fakeSCSI{ata: drive}}, smartOptions{})
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("no pass-through", func(t *testing.T) {
		_, err := readATA(context.Background(), satDevice{dev: &fakeSCSI{}}, smartOptions{})
		require.ErrorIs(t, err, ErrSMARTNotSupported)
	})
	t.Run("transport error", func(t *testing.T) {
		_, err := satDevice{dev: errSCSI{}}.execATA(context.Background(), ataCmdIdentify(), make([]byte, 512))
		require.ErrorIs(t, err, errFake)
	})
	t.Run("non-data without registers", func(t *testing.T) {
		_, err := satDevice{dev: okSCSI{}}.execATA(context.Background(), ataCmdSMARTReturnStatus(), nil)
		require.Error(t, err)
	})
}

type errSCSI struct{}

func (errSCSI) execSCSI(context.Context, []byte, []byte) (scsiResult, error) {
	return scsiResult{}, errFake
}

type okSCSI struct{}

func (okSCSI) execSCSI(context.Context, []byte, []byte) (scsiResult, error) {
	return scsiResult{}, nil
}
