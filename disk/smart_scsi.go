// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// SCSI command layer, written from T10 SPC-5 and SBC-4. Only INQUIRY,
// LOG SENSE (cumulative values, never saving) and ATA PASS-THROUGH(16)
// carrying an allowed ATA command are sent.

type scsiResult struct {
	status uint8 // SCSI status byte: 00h GOOD, 02h CHECK CONDITION
	sense  []byte
}

// scsiDevice runs one SCSI command that reads data into data, or
// transfers no data when data is empty. A transport error is returned as
// err; a SCSI status other than GOOD comes back in the result.
type scsiDevice interface {
	execSCSI(ctx context.Context, cdb, data []byte) (scsiResult, error)
}

type scsiInquiry struct {
	peripheralType uint8
	vendor         string
	product        string
	revision       string
}

const (
	scsiOpInquiry  = 0x12
	scsiOpLogSense = 0x4D

	scsiStatusGood           = 0x00
	scsiStatusCheckCondition = 0x02

	scsiSenseKeyNoSense        = 0x00
	scsiSenseKeyRecoveredError = 0x01
	scsiSenseKeyIllegalRequest = 0x05

	scsiPeripheralOptical = 0x05

	scsiLogSenseAlloc = 1024
)

func scsiCDBInquiry(evpd bool, page uint8, alloc uint16) []byte {
	b := []byte{scsiOpInquiry, 0, page, byte(alloc >> 8), byte(alloc), 0}
	if evpd {
		b[1] = 1
	}
	return b
}

// scsiCDBLogSense asks for the cumulative values (PC=01b) of a page, with
// SP=0 so nothing is saved.
func scsiCDBLogSense(page uint8) []byte {
	return []byte{scsiOpLogSense, 0, 0x40 | page&0x3F, 0, 0, 0, 0, byte(scsiLogSenseAlloc >> 8), byte(scsiLogSenseAlloc & 0xFF), 0}
}

// checkSCSICDBAllowed refuses every CDB outside the read-only list.
func checkSCSICDBAllowed(cdb []byte) error {
	if len(cdb) == 0 {
		return fmt.Errorf("empty CDB: %w", errSMARTCommandNotAllowed)
	}
	ok := false
	switch cdb[0] {
	case scsiOpInquiry:
		ok = len(cdb) == 6 && cdb[1]&^0x01 == 0 && (cdb[1]&1 == 1 || cdb[2] == 0)
	case scsiOpLogSense:
		ok = len(cdb) == 10 && cdb[1]&0x03 == 0 && cdb[2]>>6 == 1
	case satPassThrough16:
		c, valid := ataCommandFromPT16(cdb)
		if !valid {
			break
		}
		return c.checkAllowed()
	}
	if !ok {
		return fmt.Errorf("SCSI opcode %02Xh: %w", cdb[0], errSMARTCommandNotAllowed)
	}
	return nil
}

func parseSCSIInquiry(b []byte) (scsiInquiry, error) {
	if len(b) < 36 {
		return scsiInquiry{}, fmt.Errorf("INQUIRY data: %d bytes, want at least 36", len(b))
	}
	return scsiInquiry{
		peripheralType: b[0] & 0x1F,
		vendor:         trimDeviceString(b[8:16]),
		product:        trimDeviceString(b[16:32]),
		revision:       trimDeviceString(b[32:36]),
	}, nil
}

func parseSCSIVPDSerial(b []byte) (string, error) {
	if len(b) < 4 || b[1] != 0x80 {
		return "", errors.New("unit serial number VPD page: bad header")
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if 4+n > len(b) {
		return "", errors.New("unit serial number VPD page: truncated")
	}
	return trimDeviceString(b[4 : 4+n]), nil
}

func parseSCSISupportedPages(b []byte) ([]uint8, error) {
	if len(b) < 4 || b[0]&0x3F != 0 {
		return nil, errors.New("supported log pages: bad header")
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if 4+n > len(b) {
		return nil, errors.New("supported log pages: truncated")
	}
	return append([]uint8{}, b[4:4+n]...), nil
}

// parseSCSILogPage walks the parameters of a LOG SENSE page by their
// length bytes, never assuming fixed offsets.
func parseSCSILogPage(b []byte) (uint8, []SCSILogParameter, error) {
	if len(b) < 4 {
		return 0, nil, errors.New("log page: short header")
	}
	page := b[0] & 0x3F
	end := 4 + int(binary.BigEndian.Uint16(b[2:4]))
	if end > len(b) {
		return page, nil, fmt.Errorf("log page %02Xh: page length beyond buffer", page)
	}
	var params []SCSILogParameter
	for rest := b[4:end]; len(rest) > 0; {
		if len(rest) < 4 {
			return page, nil, fmt.Errorf("log page %02Xh: truncated parameter header", page)
		}
		n := 4 + int(rest[3])
		if n > len(rest) {
			return page, nil, fmt.Errorf("log page %02Xh: parameter length beyond page", page)
		}
		p := rest[:n]
		rest = rest[n:]
		params = append(params, SCSILogParameter{
			Page:    page,
			Code:    binary.BigEndian.Uint16(p),
			Control: p[2],
			Data:    append([]byte{}, p[4:]...),
		})
	}
	return page, params, nil
}

// scsiSense returns the sense key, ASC and ASCQ of fixed or descriptor
// sense data.
func scsiSense(s []byte) (key, asc, ascq uint8, ok bool) {
	if len(s) < 1 {
		return 0, 0, 0, false
	}
	switch s[0] & 0x7F {
	case 0x72, 0x73:
		if len(s) >= 4 {
			return s[1] & 0x0F, s[2], s[3], true
		}
	case 0x70, 0x71:
		if len(s) >= 14 {
			return s[2] & 0x0F, s[12], s[13], true
		}
	}
	return 0, 0, 0, false
}

// scsiResultErr maps a SCSI status and sense data to an error. ILLEGAL
// REQUEST (unsupported opcode or field) wraps ErrSMARTNotSupported.
func scsiResultErr(r scsiResult) error {
	switch r.status {
	case scsiStatusGood:
		return nil
	case scsiStatusCheckCondition:
		key, asc, ascq, ok := scsiSense(r.sense)
		if !ok {
			return errors.New("SCSI CHECK CONDITION without sense data")
		}
		switch key {
		case scsiSenseKeyNoSense, scsiSenseKeyRecoveredError:
			return nil
		case scsiSenseKeyIllegalRequest:
			return fmt.Errorf("illegal request, ASC %02Xh ASCQ %02Xh: %w", asc, ascq, ErrSMARTNotSupported)
		}
		return fmt.Errorf("SCSI sense key %Xh, ASC %02Xh ASCQ %02Xh", key, asc, ascq)
	}
	return fmt.Errorf("SCSI status %02Xh", r.status)
}

func scsiRead(ctx context.Context, dev scsiDevice, cdb, data []byte) error {
	res, err := dev.execSCSI(ctx, cdb, data)
	if err != nil {
		return err
	}
	return scsiResultErr(res)
}

// scsiLogPagesWanted are the pages the decoder uses: write, read and
// verify error counters, temperature, start-stop cycles, solid state
// media, background scan results and informational exceptions.
var scsiLogPagesWanted = []uint8{0x02, 0x03, 0x05, 0x0D, 0x0E, 0x11, 0x15, 0x2F}

// readSCSIDevice reads a SCSI device. A device whose INQUIRY vendor is
// "ATA" sits behind a SAT layer and is read as ATA. Others are read with
// LOG SENSE, after an optional ATA PASS-THROUGH probe.
func readSCSIDevice(ctx context.Context, dev scsiDevice, opts smartOptions) (SMARTRawStat, error) {
	inq := make([]byte, 96)
	if err := scsiRead(ctx, dev, scsiCDBInquiry(false, 0, 96), inq); err != nil {
		return SMARTRawStat{}, fmt.Errorf("INQUIRY: %w", err)
	}
	q, err := parseSCSIInquiry(inq)
	if err != nil {
		return SMARTRawStat{}, err
	}
	if q.peripheralType == scsiPeripheralOptical {
		return SMARTRawStat{}, fmt.Errorf("optical drive: %w", ErrSMARTNotSupported)
	}
	if q.vendor == "ATA" || opts.allowSATProbe {
		r, err := readATA(ctx, satDevice{dev: dev}, opts)
		if err == nil || q.vendor == "ATA" {
			return r, err
		}
	}
	r := SMARTRawStat{
		Protocol:         SMARTProtocolSCSI,
		Model:            strings.TrimSpace(q.vendor + " " + q.product),
		FirmwareRevision: q.revision,
	}
	vpd := make([]byte, 252)
	if scsiRead(ctx, dev, scsiCDBInquiry(true, 0x80, 252), vpd) == nil {
		if s, err := parseSCSIVPDSerial(vpd); err == nil {
			r.SerialNumber = s
		}
	}
	b := make([]byte, scsiLogSenseAlloc)
	if err := scsiRead(ctx, dev, scsiCDBLogSense(0x00), b); err != nil {
		return r, fmt.Errorf("LOG SENSE: %w", err)
	}
	if r.SCSI.SupportedPages, err = parseSCSISupportedPages(b); err != nil {
		return r, err
	}
	found := false
	for _, p := range scsiLogPagesWanted {
		if !containsByte(r.SCSI.SupportedPages, p) {
			continue
		}
		found = true
		clear(b)
		if scsiRead(ctx, dev, scsiCDBLogSense(p), b) != nil {
			continue
		}
		got, params, err := parseSCSILogPage(b)
		if err != nil || got != p {
			continue
		}
		r.SCSI.Parameters = append(r.SCSI.Parameters, params...)
	}
	if !found {
		return r, fmt.Errorf("no health log pages: %w", ErrSMARTNotSupported)
	}
	return r, nil
}
