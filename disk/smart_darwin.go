// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin

package disk

import (
	"context"
	"fmt"
	"unsafe"

	"github.com/ebitengine/purego"

	"github.com/shirou/gopsutil/v4/internal/common"
)

const (
	darwinSMARTCapableKey     = "SMART Capable"
	darwinNVMeSMARTCapableKey = "NVMe SMART Capable"
	// IOMedia, IOBlockStorageDriver, then the storage device and its
	// controller: the capability key sits within a few levels.
	darwinMaxParentDepth = 6
)

// darwinSMARTLib holds the IOKit and CoreFoundation entry points the
// plug-in path needs beyond those in internal/common.
type darwinSMARTLib struct {
	iokit                     *common.IOKitLib
	cf                        *common.CoreFoundationLib
	createPlugInInterface     uintptr
	cfUUIDCreateFromUUIDBytes uintptr
	cfBooleanTrue             uintptr
}

func newDarwinSMARTLib() (*darwinSMARTLib, error) {
	diskLibOnce.Do(initDiskLibraries)
	if diskLibErr != nil {
		return nil, diskLibErr
	}
	l := &darwinSMARTLib{iokit: diskIOKit, cf: diskCF}
	var err error
	if l.createPlugInInterface, err = diskIOKit.Dlsym("IOCreatePlugInInterfaceForService"); err != nil {
		return nil, err
	}
	if l.cfUUIDCreateFromUUIDBytes, err = diskCF.Dlsym("CFUUIDCreateFromUUIDBytes"); err != nil {
		return nil, err
	}
	p, err := diskCF.Dlsym("kCFBooleanTrue")
	if err != nil {
		return nil, err
	}
	l.cfBooleanTrue = **(**uintptr)(unsafe.Pointer(&p))
	return l, nil
}

func (l *darwinSMARTLib) cfStr(s string) uintptr {
	return uintptr(l.cf.CFStringCreateWithCString(common.KCFAllocatorDefault, s, common.KCFStringEncodingUTF8))
}

func (l *darwinSMARTLib) boolProperty(entry uint32, key string) bool {
	k := l.cfStr(key)
	defer l.cf.CFRelease(k)
	v := uintptr(l.iokit.IORegistryEntryCreateCFProperty(entry, k, common.KCFAllocatorDefault, 0))
	if v == 0 {
		return false
	}
	defer l.cf.CFRelease(v)
	return v == l.cfBooleanTrue
}

func (l *darwinSMARTLib) stringProperty(entry uint32, key string) string {
	k := l.cfStr(key)
	defer l.cf.CFRelease(k)
	v := uintptr(l.iokit.IORegistryEntryCreateCFProperty(entry, k, common.KCFAllocatorDefault, 0))
	if v == 0 {
		return ""
	}
	defer l.cf.CFRelease(v)
	buf := common.NewCStr(256)
	l.cf.CFStringGetCString(v, buf, buf.Length(), common.KCFStringEncodingUTF8)
	return buf.GoString()
}

func (l *darwinSMARTLib) uuid(u [16]byte) uintptr {
	lo, hi := darwinUUIDHalves(u)
	r, _, _ := purego.SyscallN(l.cfUUIDCreateFromUUIDBytes, 0, uintptr(lo), uintptr(hi))
	return r
}

// darwinCOM is an IUnknown-based interface: a pointer to a pointer to its
// function table.
type darwinCOM uintptr

func (o darwinCOM) fn(slot uint32) uintptr {
	p := uintptr(o)
	return (**(***[32]uintptr)(unsafe.Pointer(&p)))[slot]
}

// call passes o as the first argument. go:uintptrescapes keeps the Go
// memory behind pointer arguments in place until the call returns.
//
//go:uintptrescapes
func (o darwinCOM) call(slot uint32, args ...uintptr) int32 {
	r, _, _ := purego.SyscallN(o.fn(slot), append([]uintptr{uintptr(o)}, args...)...)
	return int32(r)
}

func (o darwinCOM) release() {
	if o != 0 {
		o.call(darwinSlotRelease)
	}
}

// open creates the SMART plug-in for service and queries its interface.
// The caller releases both.
func (l *darwinSMARTLib) open(service uint32, typeID, ifaceID [16]byte) (plugin, iface darwinCOM, err error) {
	t := l.uuid(typeID)
	defer l.cf.CFRelease(t)
	pi := l.uuid(darwinCFPlugInInterfaceID)
	defer l.cf.CFRelease(pi)
	var p uintptr
	var score int32
	r, _, _ := purego.SyscallN(l.createPlugInInterface, uintptr(service), t, pi,
		uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&score)))
	if err := darwinIOReturnErr(int32(r)); err != nil {
		return 0, 0, fmt.Errorf("IOCreatePlugInInterfaceForService: %w", err)
	}
	plugin = darwinCOM(p)
	lo, hi := darwinUUIDHalves(ifaceID)
	var i uintptr
	if hr := plugin.call(darwinSlotQueryInterface, uintptr(lo), uintptr(hi), uintptr(unsafe.Pointer(&i))); hr != 0 || i == 0 {
		plugin.release()
		return 0, 0, fmt.Errorf("QueryInterface: HRESULT %08Xh", uint32(hr))
	}
	return plugin, darwinCOM(i), nil
}

// darwinNVMe runs Identify and Get Log Page through IONVMeSMARTInterface.
// The interface has no way to set RAE.
type darwinNVMe struct{ iface darwinCOM }

func (d darwinNVMe) execNVMeAdmin(_ context.Context, cmd nvmeAdminCommand, data []byte) error {
	op, err := darwinNVMeOpFor(cmd)
	if err != nil {
		return err
	}
	return darwinIOReturnErr(d.iface.call(op.slot, uintptr(unsafe.Pointer(&data[0])), uintptr(op.a), uintptr(op.b)))
}

// darwinATA runs the SMART commands IOATASMARTInterface offers.
type darwinATA struct{ iface darwinCOM }

func (d darwinATA) execATA(_ context.Context, cmd ataCommand, data []byte) (ataRegisters, error) {
	op, err := darwinATAOpFor(cmd)
	if err != nil {
		return ataRegisters{}, err
	}
	switch {
	case op.status:
		var failing uint8
		if err := darwinIOReturnErr(d.iface.call(op.slot, uintptr(unsafe.Pointer(&failing)))); err != nil {
			return ataRegisters{}, err
		}
		return darwinStatusRegs(failing != 0), nil
	case op.slot == darwinATASlotGetIdentifyData:
		var n uint32
		return ataRegisters{}, darwinIOReturnErr(d.iface.call(op.slot, uintptr(unsafe.Pointer(&data[0])), uintptr(op.size), uintptr(unsafe.Pointer(&n))))
	case op.slot == darwinATASlotReadLogAtAddr:
		return ataRegisters{}, darwinIOReturnErr(d.iface.call(op.slot, uintptr(op.addr), uintptr(unsafe.Pointer(&data[0])), uintptr(op.size)))
	}
	return ataRegisters{}, darwinIOReturnErr(d.iface.call(op.slot, uintptr(unsafe.Pointer(&data[0]))))
}

type darwinSMARTDev struct {
	l       *darwinSMARTLib
	service uint32 // the SMART-capable ancestor of the disk
	nvme    bool
}

func (d darwinSMARTDev) read(ctx context.Context, opts smartOptions) (SMARTRawStat, error) {
	if d.service == 0 {
		return SMARTRawStat{}, fmt.Errorf("no SMART-capable IOKit driver: %w", ErrSMARTNotSupported)
	}
	if d.nvme {
		plugin, iface, err := d.l.open(d.service, darwinNVMeSMARTUserClientTypeID, darwinNVMeSMARTInterfaceID)
		if err != nil {
			return SMARTRawStat{}, err
		}
		defer plugin.release()
		defer iface.release()
		return readNVMe(ctx, darwinNVMe{iface: iface}, opts)
	}
	plugin, iface, err := d.l.open(d.service, darwinATASMARTUserClientTypeID, darwinATASMARTInterfaceID)
	if err != nil {
		return SMARTRawStat{}, err
	}
	defer plugin.release()
	defer iface.release()
	return readATA(ctx, darwinATA{iface: iface}, opts)
}

// smartService walks up from a disk's IOBlockStorageDriver to the first
// entry that advertises SMART. The caller releases the returned entry.
func (l *darwinSMARTLib) smartService(driver uint32) (uint32, bool) {
	cur := driver
	for i := 0; i < darwinMaxParentDepth; i++ {
		var parent uint32
		if l.iokit.IORegistryEntryGetParentEntry(cur, common.KIOServicePlane, &parent) != common.KERN_SUCCESS || parent == 0 {
			break
		}
		if cur != driver {
			l.iokit.IOObjectRelease(cur)
		}
		cur = parent
		if l.boolProperty(cur, darwinNVMeSMARTCapableKey) {
			return cur, true
		}
		if l.boolProperty(cur, darwinSMARTCapableKey) {
			return cur, false
		}
	}
	if cur != driver {
		l.iokit.IOObjectRelease(cur)
	}
	return 0, false
}

// SMARTRawWithContext is SMARTRaw with a context.
//
// On macOS, the disks are the whole-disk IOMedia objects under an
// IOBlockStorageDriver, named by their BSD names as IOCounters names
// them. SMART comes from the IOKit SMART plug-ins: IONVMeSMARTInterface
// for NVMe, including Apple fabric SSDs, and IOATASMARTInterface for
// internal SATA disks. They need no privileges. USB and Thunderbolt disks
// have no SMART path and are reported as not supported.
func SMARTRawWithContext(ctx context.Context, names ...string) (map[string]SMARTRawStat, error) {
	l, err := newDarwinSMARTLib()
	if err != nil {
		return map[string]SMARTRawStat{}, err
	}
	match := l.iokit.IOServiceMatching("IOMedia")
	key := l.cfStr(common.KIOMediaWholeKey)
	defer l.cf.CFRelease(key)
	l.cf.CFDictionaryAddValue(uintptr(match), key, l.cfBooleanTrue)
	var iter uint32
	if status := l.iokit.IOServiceGetMatchingServices(common.KIOMainPortDefault, uintptr(match), &iter); status != common.KERN_SUCCESS {
		return map[string]SMARTRawStat{}, fmt.Errorf("IOServiceGetMatchingServices error=%d", status)
	}
	defer l.iokit.IOObjectRelease(iter)

	var targets []smartTarget
	var services []uint32
	defer func() {
		for _, s := range services {
			l.iokit.IOObjectRelease(s)
		}
	}()
	for {
		media := l.iokit.IOIteratorNext(iter)
		if media == 0 {
			break
		}
		var driver uint32
		if l.iokit.IORegistryEntryGetParentEntry(media, common.KIOServicePlane, &driver) != common.KERN_SUCCESS {
			l.iokit.IOObjectRelease(media)
			continue
		}
		name := l.stringProperty(media, kIOBSDNameKey)
		l.iokit.IOObjectRelease(media)
		if name == "" || !l.iokit.IOObjectConformsTo(driver, "IOBlockStorageDriver") {
			l.iokit.IOObjectRelease(driver)
			continue
		}
		service, nvme := l.smartService(driver)
		l.iokit.IOObjectRelease(driver)
		if service != 0 {
			services = append(services, service)
		}
		sd := darwinSMARTDev{l: l, service: service, nvme: nvme}
		targets = append(targets, smartTarget{name: name, device: "/dev/" + name, read: sd.read})
	}
	return smartCollect(ctx, names, targets)
}
