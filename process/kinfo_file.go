// SPDX-License-Identifier: BSD-3-Clause

package process

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// kinfoFileHeaderSize covers kf_structsize, kf_type and kf_fd.
const kinfoFileHeaderSize = 12

// countKinfoFileFDs counts the open file descriptors in a FreeBSD
// kern.proc.filedesc buffer: a packed list of variable-size struct kinfo_file
// records, each starting with int32 kf_structsize, kf_type and kf_fd. Records
// for the working directory, root and text carry a negative kf_fd and are
// left out.
func countKinfoFileFDs(buf []byte, order binary.ByteOrder) (int32, error) {
	var n int32
	for off := 0; off < len(buf); {
		if len(buf)-off < kinfoFileHeaderSize {
			return 0, fmt.Errorf("kinfo_file: %d trailing bytes at offset %d", len(buf)-off, off)
		}
		size := int(int32(order.Uint32(buf[off:])))
		if size < kinfoFileHeaderSize || size > len(buf)-off {
			return 0, fmt.Errorf("kinfo_file: bad record size %d at offset %d", size, off)
		}
		if int32(order.Uint32(buf[off+8:])) >= 0 {
			n++
		}
		off += size
	}
	return n, nil
}

// splitNulStrings splits a buffer of NUL-terminated strings.
func splitNulStrings(buf []byte) []string {
	buf = bytes.TrimRight(buf, "\x00")
	if len(buf) == 0 {
		return nil
	}
	parts := bytes.Split(buf, []byte{0})
	ret := make([]string, len(parts))
	for i, p := range parts {
		ret[i] = string(p)
	}
	return ret
}

// OpenBSD's struct kinfo_file (sys/sysctl.h) uses fixed-width fields, so its
// size and the fd_fd offset are the same on every arch.
const (
	sizeOfOpenBSDKinfoFile   = 632
	openBSDKinfoFileFDOffset = 380
)

// countFixedKinfoFileFDs counts open file descriptors in an OpenBSD kern.file
// buffer of struct kinfo_file records. Records for the text, working
// directory, root and trace vnodes carry a negative fd_fd and are left out.
func countFixedKinfoFileFDs(buf []byte, order binary.ByteOrder) (int32, error) {
	if len(buf)%sizeOfOpenBSDKinfoFile != 0 {
		return 0, fmt.Errorf("kinfo_file: %d bytes is not a whole number of %d-byte records", len(buf), sizeOfOpenBSDKinfoFile)
	}
	var n int32
	for off := 0; off < len(buf); off += sizeOfOpenBSDKinfoFile {
		if int32(order.Uint32(buf[off+openBSDKinfoFileFDOffset:])) >= 0 {
			n++
		}
	}
	return n, nil
}
