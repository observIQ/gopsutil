// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
)

// Fixtures are built field by field from the spec layouts (T13 ACS, NVM
// Express Base, T10 SPC), never captured from a drive or copied from
// another tool, so their provenance is the spec alone.

// ataString encodes s as an ATA IDENTIFY string: space padded to n bytes,
// with the two characters of each 16-bit word swapped.
func ataString(s string, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = ' '
	}
	copy(b, s)
	for i := 0; i+1 < n; i += 2 {
		b[i], b[i+1] = b[i+1], b[i]
	}
	return b
}

type fxIdentify struct {
	model, serial, firmware string
	smartSupported          bool
	smartEnabled            bool
	gpl                     bool
	sectorSizeBytes         uint32 // 0 means the 512-byte default
	wwn                     uint64 // words 108-111; sets the validity bits when not 0
	rotationRate            uint16 // word 217
	checksum                bool
}

func buildATAIdentify(f fxIdentify) []byte {
	b := make([]byte, 512)
	w := func(word int, v uint16) { binary.LittleEndian.PutUint16(b[word*2:], v) }
	copy(b[10*2:], ataString(f.serial, 20))
	copy(b[23*2:], ataString(f.firmware, 8))
	copy(b[27*2:], ataString(f.model, 40))
	var w82, w84, w85, w87 uint16
	if f.smartSupported {
		w82 |= 1
	}
	if f.smartEnabled {
		w85 |= 1
	}
	if f.gpl {
		w84 |= 1 << 5
		w87 |= 1 << 5
	}
	if f.wwn != 0 {
		w84 |= 1 << 8
		w87 |= 1 << 8
		for i := 0; i < 4; i++ {
			w(108+i, uint16(f.wwn>>(48-16*i)))
		}
	}
	w(217, f.rotationRate)
	w(82, w82)
	w(83, 0x4000)
	w(84, w84|0x4000)
	w(85, w85)
	w(86, 0)
	w(87, w87|0x4000)
	if f.sectorSizeBytes != 0 && f.sectorSizeBytes != 512 {
		w(106, 0x4000|1<<12)
		binary.LittleEndian.PutUint32(b[117*2:], f.sectorSizeBytes/2)
	} else {
		w(106, 0x4000)
	}
	if f.checksum {
		b[510] = 0xA5
		var sum byte
		for _, c := range b[:511] {
			sum += c
		}
		b[511] = -sum
	}
	return b
}

type fxAttr struct {
	id           uint8
	flags        uint16
	value, worst uint8
	raw          uint64
	reserved     uint8
}

func smartChecksum(b []byte) {
	var sum byte
	for _, c := range b[:511] {
		sum += c
	}
	b[511] = -sum
}

func buildATASMARTData(attrs []fxAttr) []byte {
	b := make([]byte, 512)
	binary.LittleEndian.PutUint16(b, 0x0010)
	for i, a := range attrs {
		e := b[2+i*12:]
		e[0] = a.id
		binary.LittleEndian.PutUint16(e[1:], a.flags)
		e[3] = a.value
		e[4] = a.worst
		for k := 0; k < 6; k++ {
			e[5+k] = byte(a.raw >> (8 * k))
		}
		e[11] = a.reserved
	}
	smartChecksum(b)
	return b
}

// withStructureVersion sets bytes 0-1 of a SMART READ DATA sector.
func withStructureVersion(b []byte, v uint16) []byte {
	binary.LittleEndian.PutUint16(b, v)
	smartChecksum(b)
	return b
}

func buildATAThresholds(th map[uint8]uint8, order []uint8) []byte {
	b := make([]byte, 512)
	binary.LittleEndian.PutUint16(b, 0x0010)
	for i, id := range order {
		e := b[2+i*12:]
		e[0] = id
		e[1] = th[id]
	}
	smartChecksum(b)
	return b
}

// devstat entry flags.
const (
	fxDSSupported = 0x80
	fxDSValid     = 0x40
)

type fxDevStat struct {
	offset uint16
	flags  uint8
	value  uint64
}

func buildATADevStatPage(page uint8, entries []fxDevStat) []byte {
	b := make([]byte, 512)
	binary.LittleEndian.PutUint16(b, 0x0001)
	b[2] = page
	for _, e := range entries {
		q := e.value&(1<<56-1) | uint64(e.flags)<<56
		binary.LittleEndian.PutUint64(b[e.offset:], q)
	}
	return b
}

func buildATADevStatList(pages []uint8) []byte {
	b := make([]byte, 512)
	binary.LittleEndian.PutUint16(b, 0x0001)
	b[2] = 0
	b[8] = byte(len(pages))
	copy(b[9:], pages)
	return b
}

// fakeATA answers ATA commands from canned buffers, like a drive would.
type fakeATA struct {
	identify       []byte
	smartData      []byte
	thresholds     []byte
	devstat        map[uint8][]byte // page -> 512 bytes
	devstatErr     error
	thresholdErr   error
	returnStatus   ataRegisters
	returnErr      error
	powerMode      uint8
	powerErr       error
	identifyErr    error
	smartDataErr   error
	gplReadLogOnly bool
	extUnsupported bool // 48-bit commands fail, as on a transport without them
	sent           []ataCommand
	disallowed     []ataCommand
}

var errFake = errors.New("fake device error")

func (f *fakeATA) execATA(_ context.Context, c ataCommand, data []byte) (ataRegisters, error) {
	f.sent = append(f.sent, c)
	if err := c.checkAllowed(); err != nil {
		f.disallowed = append(f.disallowed, c)
		return ataRegisters{}, err
	}
	if c.Ext && f.extUnsupported {
		return ataRegisters{}, fmt.Errorf("fake: 48-bit command: %w", ErrSMARTNotSupported)
	}
	fill := func(src []byte) {
		copy(data, src)
	}
	switch {
	case c.Command == 0xEC:
		if f.identifyErr != nil {
			return ataRegisters{}, f.identifyErr
		}
		fill(f.identify)
	case c.Command == 0xE5:
		if f.powerErr != nil {
			return ataRegisters{}, f.powerErr
		}
		return ataRegisters{Count: uint16(f.powerMode), Status: 0x50}, nil
	case c.Command == 0xB0 && c.Features == 0xDA:
		return f.returnStatus, f.returnErr
	case c.Command == 0xB0 && c.Features == 0xD0:
		if f.smartDataErr != nil {
			return ataRegisters{}, f.smartDataErr
		}
		fill(f.smartData)
	case c.Command == 0xB0 && c.Features == 0xD1:
		if f.thresholdErr != nil || f.thresholds == nil {
			return ataRegisters{}, errors.Join(errFake, f.thresholdErr)
		}
		fill(f.thresholds)
	case c.Command == 0x2F:
		if f.devstatErr != nil {
			return ataRegisters{}, f.devstatErr
		}
		page := uint8(c.LBA >> 8)
		p, ok := f.devstat[page]
		if !ok || uint8(c.LBA) != 0x04 {
			return ataRegisters{}, errFake
		}
		fill(p)
	case c.Command == 0xB0 && c.Features == 0xD5:
		if f.devstatErr != nil {
			return ataRegisters{}, f.devstatErr
		}
		if _, ok := f.devstat[0]; !ok {
			return ataRegisters{}, errFake
		}
		// Pages the log does not list read back as zeros.
		for i := 0; i < int(c.Count); i++ {
			copy(data[i*512:], f.devstat[uint8(i)])
		}
	default:
		return ataRegisters{}, fmt.Errorf("fake: unexpected command %02x", c.Command)
	}
	return ataRegisters{Status: 0x50}, nil
}

var (
	fxRegsPassed = ataRegisters{Status: 0x50, LBA: 0xC24F00}
	fxRegsFailed = ataRegisters{Status: 0x50, LBA: 0x2CF400}
)

// buildNVMeHealth builds log page 02h with every field set to a distinct
// value so an offset mistake shows up.
func buildNVMeHealth(criticalWarning uint8, kelvin uint16, unitsReadHi uint64) []byte {
	b := make([]byte, 512)
	b[0] = criticalWarning
	binary.LittleEndian.PutUint16(b[1:], kelvin)
	b[3] = 97 // available spare
	b[4] = 10 // threshold
	b[5] = 3  // percentage used
	b[6] = 0  // endurance group summary
	u128 := func(off int, lo, hi uint64) {
		binary.LittleEndian.PutUint64(b[off:], lo)
		binary.LittleEndian.PutUint64(b[off+8:], hi)
	}
	u128(32, 1000, unitsReadHi)
	u128(48, 2000, 0)
	u128(64, 3000, 0)
	u128(80, 4000, 0)
	u128(96, 50, 0)
	u128(112, 60, 0)
	u128(128, 70, 0)
	u128(144, 8, 0)
	u128(160, 9, 0)
	u128(176, 11, 0)
	binary.LittleEndian.PutUint32(b[192:], 12)
	binary.LittleEndian.PutUint32(b[196:], 13)
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint16(b[200+2*i:], uint16(300+i))
	}
	binary.LittleEndian.PutUint32(b[216:], 14)
	binary.LittleEndian.PutUint32(b[220:], 15)
	binary.LittleEndian.PutUint32(b[224:], 16)
	binary.LittleEndian.PutUint32(b[228:], 17)
	return b
}

func buildNVMeIdentifyController(model, serial, fw string) []byte {
	b := make([]byte, 4096)
	pad := func(off, n int, s string) {
		for i := 0; i < n; i++ {
			b[off+i] = ' '
		}
		copy(b[off:], s)
	}
	pad(4, 20, serial)
	pad(24, 40, model)
	pad(64, 8, fw)
	return b
}

type fakeNVMe struct {
	identify    []byte
	identifyErr error
	health      []byte
	healthErr   error
	sent        []nvmeAdminCommand
	disallowed  []nvmeAdminCommand
}

func (f *fakeNVMe) execNVMeAdmin(_ context.Context, c nvmeAdminCommand, data []byte) error {
	f.sent = append(f.sent, c)
	if err := c.checkAllowed(); err != nil {
		f.disallowed = append(f.disallowed, c)
		return err
	}
	switch c.Opcode {
	case 0x06:
		if f.identifyErr != nil {
			return f.identifyErr
		}
		copy(data, f.identify)
	case 0x02:
		if f.healthErr != nil {
			return f.healthErr
		}
		copy(data, f.health)
	}
	return nil
}

// SCSI fixtures.

type fxParam struct {
	code    uint16
	control uint8
	data    []byte
}

func buildSCSILogPage(page uint8, params []fxParam) []byte {
	var body []byte
	for _, p := range params {
		h := []byte{byte(p.code >> 8), byte(p.code), p.control, byte(len(p.data))}
		body = append(body, h...)
		body = append(body, p.data...)
	}
	b := []byte{page, 0, byte(len(body) >> 8), byte(len(body))}
	return append(b, body...)
}

func buildSCSISupportedPages(pages []uint8) []byte {
	b := []byte{0, 0, 0, byte(len(pages))}
	return append(b, pages...)
}

func buildSCSIInquiry(ptype uint8, vendor, product, rev string) []byte {
	b := make([]byte, 96)
	b[0] = ptype
	b[4] = 91
	pad := func(off, n int, s string) {
		for i := 0; i < n; i++ {
			b[off+i] = ' '
		}
		copy(b[off:], s)
	}
	pad(8, 8, vendor)
	pad(16, 16, product)
	pad(32, 4, rev)
	return b
}

func buildSCSIVPDSerial(s string) []byte {
	b := []byte{0, 0x80, 0, byte(len(s))}
	return append(b, s...)
}

// descSense builds descriptor-format sense data carrying an ATA Status
// Return descriptor, as SAT returns for CK_COND=1.
// The ASC/ASCQ is 00h/1Dh, ATA PASS-THROUGH information available.
func descSense(key uint8, r ataRegisters) []byte {
	d := make([]byte, 14)
	d[0] = 0x09
	d[1] = 0x0C
	d[3] = r.Error
	d[4] = byte(r.Count >> 8)
	d[5] = byte(r.Count)
	d[6] = byte(r.LBA >> 24)
	d[7] = byte(r.LBA)
	d[8] = byte(r.LBA >> 32)
	d[9] = byte(r.LBA >> 8)
	d[10] = byte(r.LBA >> 40)
	d[11] = byte(r.LBA >> 16)
	d[12] = r.Device
	d[13] = r.Status
	h := []byte{0x72, key, 0x00, 0x1D, 0, 0, 0, byte(len(d))}
	return append(h, d...)
}

// fixedSense builds fixed-format sense data with the ATA registers in the
// INFORMATION and COMMAND-SPECIFIC INFORMATION fields, as SAT-3 defines it.
func fixedSense(key, asc, ascq uint8, r ataRegisters) []byte {
	b := make([]byte, 18)
	b[0] = 0x70
	b[2] = key
	b[3] = r.Error
	b[4] = r.Status
	b[5] = r.Device
	b[6] = byte(r.Count)
	b[7] = 10
	b[9] = byte(r.LBA >> 16)
	b[10] = byte(r.LBA >> 8)
	b[11] = byte(r.LBA)
	b[12] = asc
	b[13] = ascq
	return b
}

// fakeSCSI is a SCSI device. ATA PASS-THROUGH(16) goes to ata when set,
// which makes it a SAT layer like Linux libata.
type fakeSCSI struct {
	inquiry    []byte
	serial     []byte
	pages      map[uint8][]byte // LOG SENSE page -> response; 00h is the list
	logErr     bool             // LOG SENSE is ILLEGAL REQUEST
	ata        *fakeATA
	fixedSense bool
	sent       [][]byte
	disallowed [][]byte
}

func (f *fakeSCSI) execSCSI(ctx context.Context, cdb, data []byte) (scsiResult, error) {
	f.sent = append(f.sent, append([]byte(nil), cdb...))
	if err := checkSCSICDBAllowed(cdb); err != nil {
		f.disallowed = append(f.disallowed, append([]byte(nil), cdb...))
		return scsiResult{}, err
	}
	illegal := scsiResult{status: 2, sense: []byte{0x72, 0x05, 0x20, 0x00, 0, 0, 0, 0}}
	switch cdb[0] {
	case 0x12:
		if cdb[1]&1 != 0 {
			if f.serial == nil {
				return illegal, nil
			}
			copy(data, f.serial)
			return scsiResult{}, nil
		}
		copy(data, f.inquiry)
		return scsiResult{}, nil
	case 0x4D:
		if f.logErr {
			return illegal, nil
		}
		p, ok := f.pages[cdb[2]&0x3F]
		if !ok {
			return scsiResult{status: 2, sense: []byte{0x72, 0x05, 0x24, 0x00, 0, 0, 0, 0}}, nil
		}
		copy(data, p)
		return scsiResult{}, nil
	case 0x85:
		if f.ata == nil {
			return illegal, nil
		}
		c, _ := ataCommandFromPT16(cdb)
		regs, err := f.ata.execATA(ctx, c, data)
		if err != nil {
			r := ataRegisters{Status: 0x51, Error: 0x04}
			return scsiResult{status: 2, sense: descSense(0x0B, r)}, nil
		}
		if cdb[2]&0x20 == 0 {
			return scsiResult{}, nil
		}
		if f.fixedSense {
			return scsiResult{status: 2, sense: fixedSense(0x01, 0x00, 0x1D, regs)}, nil
		}
		return scsiResult{status: 2, sense: descSense(0x01, regs)}, nil
	}
	return illegal, nil
}
