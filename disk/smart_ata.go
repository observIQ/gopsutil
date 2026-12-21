// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// ATA command layer, written from T13 ACS-4 and T10 SAT-4. Every command
// is read-only, and checkAllowed refuses anything outside the list.

type ataProtocol uint8

const (
	ataNonData ataProtocol = iota
	ataPIOIn
)

// ataCommand holds the ATA registers of one command. LBA carries the
// 48-bit LBA field; for the SMART commands its bits 23:8 hold the
// C2h/4Fh signature.
type ataCommand struct {
	Command  uint8
	Features uint8
	Count    uint16
	LBA      uint64
	Device   uint8
	Ext      bool
	Protocol ataProtocol
}

// ataRegisters holds the output registers of a completed command.
type ataRegisters struct {
	Error  uint8
	Status uint8
	Device uint8
	Count  uint16
	LBA    uint64
}

type ataIdentity struct {
	model, serial, firmware string
	smartSupported          bool
	smartEnabled            bool
	gpl                     bool
	logicalSectorSize       uint32
	wwn                     string // "" when not valid
	rotationRate            uint16
}

// ataDevice runs one ATA command. data is nil for non-data commands, and
// the output registers are returned for those. For PIO data-in commands
// the registers may be zero.
type ataDevice interface {
	execATA(ctx context.Context, cmd ataCommand, data []byte) (ataRegisters, error)
}

const (
	ataCmdCodeIdentify       = 0xEC
	ataCmdCodeCheckPowerMode = 0xE5
	ataCmdCodeReadLogExt     = 0x2F
	ataCmdCodeSMART          = 0xB0

	ataSMARTReadData       = 0xD0
	ataSMARTReadThresholds = 0xD1
	ataSMARTReadLog        = 0xD5
	ataSMARTReturnStatus   = 0xDA

	ataSMARTSignature = 0xC24F00 // LBA High C2h, LBA Mid 4Fh

	ataLogDeviceStatistics = 0x04

	ataStatusErr = 0x01
	ataErrorAbrt = 0x04
)

var errSMARTCommandNotAllowed = errors.New("command not on the read-only allowlist")

func ataCmdIdentify() ataCommand {
	return ataCommand{Command: ataCmdCodeIdentify, Count: 1, Protocol: ataPIOIn}
}

func ataCmdCheckPowerMode() ataCommand {
	return ataCommand{Command: ataCmdCodeCheckPowerMode, Protocol: ataNonData}
}

func ataCmdSMARTReturnStatus() ataCommand {
	return ataCommand{Command: ataCmdCodeSMART, Features: ataSMARTReturnStatus, LBA: ataSMARTSignature, Protocol: ataNonData}
}

func ataCmdSMARTReadData() ataCommand {
	return ataCommand{Command: ataCmdCodeSMART, Features: ataSMARTReadData, Count: 1, LBA: ataSMARTSignature, Protocol: ataPIOIn}
}

func ataCmdSMARTReadThresholds() ataCommand {
	return ataCommand{Command: ataCmdCodeSMART, Features: ataSMARTReadThresholds, Count: 1, LBA: ataSMARTSignature, Protocol: ataPIOIn}
}

// ataCmdReadLogExt reads one 512-byte page of the Device Statistics log
// with READ LOG EXT. LBA bits 7:0 hold the log address and bits 15:8 the
// page number.
func ataCmdReadLogExt(page uint8) ataCommand {
	lba := uint64(ataLogDeviceStatistics) | uint64(page)<<8
	return ataCommand{Command: ataCmdCodeReadLogExt, Count: 1, LBA: lba, Device: 0x40, Ext: true, Protocol: ataPIOIn}
}

// ataCmdSMARTReadLog reads count pages of the Device Statistics log with
// SMART READ LOG, from page 0.
func ataCmdSMARTReadLog(count uint8) ataCommand {
	return ataCommand{Command: ataCmdCodeSMART, Features: ataSMARTReadLog, Count: uint16(count), LBA: ataSMARTSignature | ataLogDeviceStatistics, Protocol: ataPIOIn}
}

// checkAllowed refuses any command that is not one of the read-only
// commands above. Transports call it before sending, so no code path can
// send a command that writes or changes device state.
func (c ataCommand) checkAllowed() error {
	ok := false
	switch c.Command {
	case ataCmdCodeIdentify:
		ok = c.Protocol == ataPIOIn && !c.Ext && c.Count <= 1 && c.Features == 0
	case ataCmdCodeCheckPowerMode:
		ok = c.Protocol == ataNonData && !c.Ext && c.Features == 0
	case ataCmdCodeReadLogExt:
		ok = c.Protocol == ataPIOIn && c.Ext && c.Count >= 1 && c.LBA&0xFF == ataLogDeviceStatistics && c.Features == 0
	case ataCmdCodeSMART:
		if c.Ext || c.LBA&^0xFF != ataSMARTSignature {
			break
		}
		low := uint8(c.LBA)
		switch c.Features {
		case ataSMARTReadData, ataSMARTReadThresholds:
			ok = c.Protocol == ataPIOIn && c.Count == 1 && low == 0
		case ataSMARTReadLog:
			ok = c.Protocol == ataPIOIn && c.Count >= 1 && low == ataLogDeviceStatistics
		case ataSMARTReturnStatus:
			ok = c.Protocol == ataNonData && low == 0
		}
	}
	if !ok {
		return fmt.Errorf("ATA command %02Xh features %02Xh: %w", c.Command, c.Features, errSMARTCommandNotAllowed)
	}
	return nil
}

const (
	satPassThrough16 = 0x85
	satProtoNonData  = 3
	satProtoPIOIn    = 4
)

// satPT16 builds an ATA PASS-THROUGH(16) CDB (SAT-4). ckCond asks the SAT
// layer to return the output registers in sense data.
func satPT16(c ataCommand, ckCond bool) []byte {
	b := make([]byte, 16)
	b[0] = satPassThrough16
	proto := byte(satProtoNonData)
	if c.Protocol == ataPIOIn {
		proto = satProtoPIOIn
	}
	b[1] = proto << 1
	if c.Ext {
		b[1] |= 1
	}
	if ckCond {
		b[2] |= 0x20
	}
	if c.Protocol == ataPIOIn {
		// T_DIR from device, BYT_BLOK blocks, T_LENGTH in COUNT.
		b[2] |= 0x08 | 0x04 | 0x02
	}
	b[4] = c.Features
	b[6] = byte(c.Count)
	b[8] = byte(c.LBA)
	b[10] = byte(c.LBA >> 8)
	b[12] = byte(c.LBA >> 16)
	if c.Ext {
		b[5] = byte(c.Count >> 8)
		b[7] = byte(c.LBA >> 24)
		b[9] = byte(c.LBA >> 32)
		b[11] = byte(c.LBA >> 40)
	}
	b[13] = c.Device
	b[14] = c.Command
	return b
}

// ataCommandFromPT16 decodes an ATA PASS-THROUGH(16) CDB. It reports false
// for anything satPT16 would not build, so the allowlist sees every field
// the device would act on.
func ataCommandFromPT16(b []byte) (ataCommand, bool) {
	if len(b) != 16 || b[0] != satPassThrough16 || b[3] != 0 || b[15] != 0 {
		return ataCommand{}, false
	}
	c := ataCommand{Ext: b[1]&1 != 0, Features: b[4], Device: b[13], Command: b[14]}
	switch (b[1] >> 1) & 0x0F {
	case satProtoNonData:
		c.Protocol = ataNonData
		if b[2]&^0x20 != 0 {
			return ataCommand{}, false
		}
	case satProtoPIOIn:
		c.Protocol = ataPIOIn
		if b[2]&^0x20 != 0x0E {
			return ataCommand{}, false
		}
	default:
		return ataCommand{}, false
	}
	if b[1]>>5 != 0 {
		return ataCommand{}, false
	}
	c.Count = uint16(b[6])
	c.LBA = uint64(b[8]) | uint64(b[10])<<8 | uint64(b[12])<<16
	if c.Ext {
		c.Count |= uint16(b[5]) << 8
		c.LBA |= uint64(b[7])<<24 | uint64(b[9])<<32 | uint64(b[11])<<40
	} else if b[5] != 0 || b[7] != 0 || b[9] != 0 || b[11] != 0 {
		return ataCommand{}, false
	}
	return c, true
}

func ataIDString(b []byte) string {
	s := make([]byte, len(b))
	for i := 0; i+1 < len(b); i += 2 {
		s[i], s[i+1] = b[i+1], b[i]
	}
	return trimDeviceString(s)
}

// trimDeviceString cuts at the first NUL and trims space padding.
func trimDeviceString(b []byte) string {
	s := string(b)
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func checksum512(b []byte) bool {
	var sum byte
	for _, c := range b[:512] {
		sum += c
	}
	return sum == 0
}

// validWord reports the 01b pattern in bits 15:14 that marks words 83, 84
// and 87 as valid.
func validWord(w uint16) bool { return w&0xC000 == 0x4000 }

func parseATAIdentify(b []byte) (ataIdentity, error) {
	if len(b) < 512 {
		return ataIdentity{}, fmt.Errorf("IDENTIFY DEVICE data: %d bytes, want 512", len(b))
	}
	if b[510] == 0xA5 && !checksum512(b) {
		return ataIdentity{}, errors.New("IDENTIFY DEVICE data: bad checksum")
	}
	w := func(i int) uint16 { return binary.LittleEndian.Uint16(b[i*2:]) }
	id := ataIdentity{
		serial:            ataIDString(b[10*2 : 20*2]),
		firmware:          ataIDString(b[23*2 : 27*2]),
		model:             ataIDString(b[27*2 : 47*2]),
		logicalSectorSize: 512,
		wwn:               parseATAWWN(w),
		rotationRate:      w(217),
	}
	if w82 := w(82); w82 != 0xFFFF {
		id.smartSupported = w82&1 != 0
	}
	if w85 := w(85); w85 != 0xFFFF {
		id.smartEnabled = w85&1 != 0
	}
	id.gpl = (validWord(w(84)) && w(84)&(1<<5) != 0) || (validWord(w(87)) && w(87)&(1<<5) != 0)
	if w106 := w(106); validWord(w106) && w106&(1<<12) != 0 {
		if words := binary.LittleEndian.Uint32(b[117*2:]); words != 0 {
			id.logicalSectorSize = words * 2
		}
	}
	return id, nil
}

// parseATAWWN reads the World Wide Name from IDENTIFY DEVICE words 108-111.
// ACS sets bit 8 of words 84 and 87 on a device that has one, and fixes the
// NAA field at 5h. Anything else returns "".
func parseATAWWN(w func(int) uint16) string {
	for _, i := range []int{84, 87} {
		if !validWord(w(i)) || w(i)&(1<<8) == 0 {
			return ""
		}
	}
	if w(108)>>12 != 5 {
		return ""
	}
	return fmt.Sprintf("%04x%04x%04x%04x", w(108), w(109), w(110), w(111))
}

func parseATASMARTData(b []byte) ([]ATASMARTAttribute, error) {
	if len(b) < 512 {
		return nil, fmt.Errorf("SMART READ DATA: %d bytes, want 512", len(b))
	}
	if !checksum512(b) {
		return nil, errors.New("SMART READ DATA: bad checksum")
	}
	attrs := []ATASMARTAttribute{}
	for i := 0; i < 30; i++ {
		e := b[2+i*12 : 2+(i+1)*12]
		if e[0] == 0 {
			continue
		}
		var raw uint64
		for k := 5; k >= 0; k-- {
			raw = raw<<8 | uint64(e[5+k])
		}
		attrs = append(attrs, ATASMARTAttribute{
			ID:       e[0],
			Flags:    binary.LittleEndian.Uint16(e[1:]),
			Value:    e[3],
			Worst:    e[4],
			Raw:      raw,
			Reserved: e[11],
		})
	}
	return attrs, nil
}

// applyATAThresholds sets the thresholds from SMART READ ATTRIBUTE
// THRESHOLDS data. It changes nothing when the data is invalid.
func applyATAThresholds(attrs []ATASMARTAttribute, b []byte) error {
	if len(b) < 512 {
		return fmt.Errorf("SMART READ THRESHOLDS: %d bytes, want 512", len(b))
	}
	if !checksum512(b) {
		return errors.New("SMART READ THRESHOLDS: bad checksum")
	}
	th := make(map[uint8]uint8, 30)
	for i := 0; i < 30; i++ {
		e := b[2+i*12:]
		if e[0] != 0 {
			th[e[0]] = e[1]
		}
	}
	for i := range attrs {
		if v, ok := th[attrs[i].ID]; ok {
			attrs[i].Threshold = v
			attrs[i].HasThreshold = true
		}
	}
	return nil
}

// parseATADevStatPageList parses page 00h of the Device Statistics log,
// the list of supported pages.
func parseATADevStatPageList(b []byte) ([]uint8, error) {
	if len(b) < 512 {
		return nil, fmt.Errorf("device statistics page list: %d bytes, want 512", len(b))
	}
	if b[2] != 0 {
		return nil, fmt.Errorf("device statistics page list: page number %d", b[2])
	}
	n := int(b[8])
	if 9+n > 512 {
		return nil, errors.New("device statistics page list: entry count too large")
	}
	return append([]uint8{}, b[9:9+n]...), nil
}

// parseATADevStatPage parses one Device Statistics page. Each statistic is
// a little-endian qword whose top byte holds its flags; entries without
// the supported flag are left out.
func parseATADevStatPage(b []byte, page uint8) ([]ATADeviceStatistic, error) {
	if len(b) < 512 {
		return nil, fmt.Errorf("device statistics page %02Xh: %d bytes, want 512", page, len(b))
	}
	if b[2] != page {
		return nil, fmt.Errorf("device statistics page %02Xh: header says page %02Xh", page, b[2])
	}
	var stats []ATADeviceStatistic
	for off := 8; off+8 <= 512; off += 8 {
		q := binary.LittleEndian.Uint64(b[off:])
		flags := uint8(q >> 56)
		if flags&0x80 == 0 {
			continue
		}
		stats = append(stats, ATADeviceStatistic{Page: page, Offset: uint16(off), Flags: flags, Value: q & (1<<56 - 1)})
	}
	return stats, nil
}

// ataReturnStatus reads the SMART RETURN STATUS verdict from LBA Mid and
// LBA High.
func ataReturnStatus(r ataRegisters) SMARTHealth {
	mid, high := byte(r.LBA>>8), byte(r.LBA>>16)
	switch {
	case mid == 0x4F && high == 0xC2:
		return SMARTHealthPassed
	case mid == 0xF4 && high == 0x2C:
		return SMARTHealthFailed
	}
	return SMARTHealthUnknown
}

// parseSATSense reads the ATA output registers from sense data, either an
// ATA Status Return descriptor (descriptor format) or the fixed-format
// layout SAT defines for ASC/ASCQ 00h/1Dh.
func parseSATSense(s []byte) (ataRegisters, bool) {
	if len(s) < 8 {
		return ataRegisters{}, false
	}
	switch s[0] & 0x7F {
	case 0x72, 0x73:
		rest := s[8:min(8+int(s[7]), len(s))]
		for len(rest) >= 2 {
			dlen := 2 + int(rest[1])
			if dlen > len(rest) {
				return ataRegisters{}, false
			}
			d := rest[:dlen]
			rest = rest[dlen:]
			if d[0] == 0x09 && len(d) >= 14 {
				return ataRegisters{
					Error:  d[3],
					Count:  uint16(d[4])<<8 | uint16(d[5]),
					LBA:    uint64(d[7]) | uint64(d[9])<<8 | uint64(d[11])<<16 | uint64(d[6])<<24 | uint64(d[8])<<32 | uint64(d[10])<<40,
					Device: d[12],
					Status: d[13],
				}, true
			}
		}
	case 0x70, 0x71:
		if len(s) < 14 || s[12] != 0x00 || s[13] != 0x1D {
			return ataRegisters{}, false
		}
		return ataRegisters{
			Error:  s[3],
			Status: s[4],
			Device: s[5],
			Count:  uint16(s[6]),
			LBA:    uint64(s[11]) | uint64(s[10])<<8 | uint64(s[9])<<16,
		}, true
	}
	return ataRegisters{}, false
}

var ataDevStatPagesWanted = []uint8{0x01, 0x03, 0x04, 0x05, 0x06, 0x07}

// readATA reads identity and health from an ATA device. It never enables
// SMART, starts a self-test or changes any setting.
func readATA(ctx context.Context, dev ataDevice, opts smartOptions) (SMARTRawStat, error) {
	idb := make([]byte, 512)
	if _, err := dev.execATA(ctx, ataCmdIdentify(), idb); err != nil {
		return SMARTRawStat{}, fmt.Errorf("IDENTIFY DEVICE: %w", err)
	}
	id, err := parseATAIdentify(idb)
	if err != nil {
		return SMARTRawStat{}, err
	}
	r := SMARTRawStat{
		Protocol:         SMARTProtocolATA,
		Model:            id.model,
		SerialNumber:     id.serial,
		FirmwareRevision: id.firmware,
		ATA: ATASMARTData{
			SMARTSupported:    id.smartSupported,
			SMARTEnabled:      id.smartEnabled,
			ReturnStatus:      SMARTHealthUnknown,
			LogicalSectorSize: id.logicalSectorSize,
			WWN:               id.wwn,
			RotationRate:      id.rotationRate,
		},
	}
	if !id.smartSupported {
		return r, ErrSMARTNotSupported
	}
	if !id.smartEnabled {
		return r, ErrSMARTDisabled
	}
	if opts.skipStandby {
		// Count 00h is standby, 01h is the ACS-3 Standby_y state. If the
		// mode cannot be read, carry on: the drive answered IDENTIFY.
		if regs, err := dev.execATA(ctx, ataCmdCheckPowerMode(), nil); err == nil {
			if m := uint8(regs.Count); m == 0x00 || m == 0x01 {
				return r, ErrDeviceStandby
			}
		}
	}
	if regs, err := dev.execATA(ctx, ataCmdSMARTReturnStatus(), nil); err == nil {
		r.ATA.ReturnStatus = ataReturnStatus(regs)
	}
	data := make([]byte, 512)
	if _, err := dev.execATA(ctx, ataCmdSMARTReadData(), data); err != nil {
		return r, fmt.Errorf("SMART READ DATA: %w", err)
	}
	if r.ATA.Attributes, err = parseATASMARTData(data); err != nil {
		return r, err
	}
	r.ATA.StructureVersion = binary.LittleEndian.Uint16(data)
	// Thresholds are obsolete in recent ACS; their absence is not an error.
	th := make([]byte, 512)
	if _, err := dev.execATA(ctx, ataCmdSMARTReadThresholds(), th); err == nil {
		_ = applyATAThresholds(r.ATA.Attributes, th)
	}
	r.ATA.DeviceStatistics = readATADevStats(ctx, dev, id.gpl)
	return r, nil
}

// readATADevStats reads the Device Statistics log, with READ LOG EXT when
// the General Purpose Logging feature set is there and SMART READ LOG
// otherwise, or when the transport cannot send 48-bit commands. It is best
// effort: failures leave statistics out.
func readATADevStats(ctx context.Context, dev ataDevice, gpl bool) []ATADeviceStatistic {
	var stats []ATADeviceStatistic
	if gpl {
		b := make([]byte, 512)
		if _, err := dev.execATA(ctx, ataCmdReadLogExt(0), b); err != nil {
			if errors.Is(err, ErrSMARTNotSupported) {
				return readATADevStatsSMARTLog(ctx, dev)
			}
			return nil
		}
		list, err := parseATADevStatPageList(b)
		if err != nil {
			return nil
		}
		for _, p := range ataDevStatPagesWanted {
			if !containsByte(list, p) {
				continue
			}
			if _, err := dev.execATA(ctx, ataCmdReadLogExt(p), b); err != nil {
				continue
			}
			if s, err := parseATADevStatPage(b, p); err == nil {
				stats = append(stats, s...)
			}
		}
		return stats
	}
	return readATADevStatsSMARTLog(ctx, dev)
}

func readATADevStatsSMARTLog(ctx context.Context, dev ataDevice) []ATADeviceStatistic {
	var stats []ATADeviceStatistic
	b := make([]byte, 512)
	if _, err := dev.execATA(ctx, ataCmdSMARTReadLog(1), b); err != nil {
		return nil
	}
	list, err := parseATADevStatPageList(b)
	if err != nil {
		return nil
	}
	var maxPage uint8
	for _, p := range ataDevStatPagesWanted {
		if containsByte(list, p) {
			maxPage = p
		}
	}
	if maxPage == 0 {
		return nil
	}
	all := make([]byte, 512*(int(maxPage)+1))
	if _, err := dev.execATA(ctx, ataCmdSMARTReadLog(maxPage+1), all); err != nil {
		return nil
	}
	for _, p := range ataDevStatPagesWanted {
		if p > maxPage || !containsByte(list, p) {
			continue
		}
		if s, err := parseATADevStatPage(all[int(p)*512:int(p+1)*512], p); err == nil {
			stats = append(stats, s...)
		}
	}
	return stats
}

func containsByte(list []uint8, v uint8) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// satDevice sends ATA commands to a SCSI device through ATA PASS-THROUGH(16),
// the SAT translation Linux libata, FreeBSD CAM, OpenBSD atascsi and the
// illumos sata framework implement.
type satDevice struct{ dev scsiDevice }

func (s satDevice) execATA(ctx context.Context, cmd ataCommand, data []byte) (ataRegisters, error) {
	if err := cmd.checkAllowed(); err != nil {
		return ataRegisters{}, err
	}
	ck := cmd.Protocol == ataNonData
	res, err := s.dev.execSCSI(ctx, satPT16(cmd, ck), data)
	if err != nil {
		return ataRegisters{}, err
	}
	regs, have := parseSATSense(res.sense)
	if have {
		if regs.Status&ataStatusErr != 0 {
			if regs.Error&ataErrorAbrt != 0 {
				return regs, fmt.Errorf("ATA command %02Xh aborted: %w", cmd.Command, ErrSMARTNotSupported)
			}
			return regs, fmt.Errorf("ATA command %02Xh failed, error register %02Xh", cmd.Command, regs.Error)
		}
	} else if err := scsiResultErr(res); err != nil {
		return ataRegisters{}, err
	}
	if ck && !have {
		return ataRegisters{}, fmt.Errorf("ATA command %02Xh: no output registers returned", cmd.Command)
	}
	return regs, nil
}
