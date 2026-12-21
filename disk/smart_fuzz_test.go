// SPDX-License-Identifier: BSD-3-Clause

package disk

import "testing"

// The parsers read buffers filled by devices and drivers, which can be
// short or hostile. They must return an error, never panic.

func FuzzParseATAIdentify(f *testing.F) {
	f.Add(buildATAIdentify(fxIdentify{model: "m", smartSupported: true, checksum: true}))
	f.Add([]byte{})
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = parseATAIdentify(b) })
}

func FuzzParseATASMARTData(f *testing.F) {
	f.Add(buildATASMARTData(fxAttrs))
	f.Fuzz(func(_ *testing.T, b []byte) {
		attrs, err := parseATASMARTData(b)
		if err == nil {
			_ = applyATAThresholds(attrs, b)
		}
	})
}

func FuzzParseATADevStat(f *testing.F) {
	f.Add(buildATADevStatPage(1, []fxDevStat{{offset: 8, flags: 0xC0, value: 1}}), uint8(1))
	f.Add(buildATADevStatList([]uint8{0, 1}), uint8(0))
	f.Fuzz(func(_ *testing.T, b []byte, page uint8) {
		_, _ = parseATADevStatPage(b, page)
		_, _ = parseATADevStatPageList(b)
	})
}

func FuzzParseSATSense(f *testing.F) {
	f.Add(descSense(1, fxRegsPassed))
	f.Add(fixedSense(1, 0, 0x1D, fxRegsPassed))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = parseSATSense(b)
		_, _, _, _ = scsiSense(b)
	})
}

func FuzzATACommandFromPT16(f *testing.F) {
	f.Add(satPT16(ataCmdIdentify(), false))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = ataCommandFromPT16(b)
		_ = checkSCSICDBAllowed(b)
	})
}

func FuzzParseNVMe(f *testing.F) {
	f.Add(buildNVMeHealth(1, 300, 0))
	f.Add(buildNVMeIdentifyController("m", "s", "f"))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = parseNVMeSMARTLog(b)
		_, _, _, _ = parseNVMeIdentifyController(b)
	})
}

func FuzzParseSCSI(f *testing.F) {
	f.Add(buildSCSILogPage(0x0D, []fxParam{{code: 0, data: []byte{0, 38}}}))
	f.Add(buildSCSIInquiry(0, "ATA", "x", "y"))
	f.Add(buildSCSIVPDSerial("abc"))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _, _ = parseSCSILogPage(b)
		_, _ = parseSCSISupportedPages(b)
		_, _ = parseSCSIInquiry(b)
		_, _ = parseSCSIVPDSerial(b)
	})
}

func FuzzDecodeSMART(f *testing.F) {
	f.Add(buildSCSILogPage(0x2F, []fxParam{{code: 0, data: []byte{0x5D}}}))
	f.Fuzz(func(_ *testing.T, b []byte) {
		page, params, err := parseSCSILogPage(b)
		if err != nil {
			return
		}
		_ = decodeSMART(SMARTRawStat{Protocol: SMARTProtocolSCSI, SCSI: SCSIHealthLog{SupportedPages: []uint8{page}, Parameters: params}})
	})
}
