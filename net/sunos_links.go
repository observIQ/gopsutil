// SPDX-License-Identifier: BSD-3-Clause
package net

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	kstatSplit = regexp.MustCompile(`[:\s]+`)
	// sunosZoneLink matches the name that SmartOS gives a zone's link in the global zone.
	sunosZoneLink = regexp.MustCompile(`^z\d+_(.+)$`)
)

const sunosLinkStats = "/^(rbytes64|ipackets64|ierrors|obytes64|opackets64|oerrors|idrops64|odrops64|dl_idrops|dl_odrops|zonename)$/"

// sunosLinkCounters returns the counters of each datalink under the name that dladm(8), ipadm(8) and
// net.Interfaces use. A link can have another name than its device: Solaris names the first one net0,
// whatever its driver is, and `dladm rename-link` can change the name on illumos too.
//
// The kernel lists each link once in the kstat module "link", under its current name: physical links,
// VNICs, aggregations, etherstubs and so on. A zone sees only its own links. The global zone sees the
// links of every zone, and this is its only view of their traffic, as a veth interface is on a Linux
// host. Two zones can have a link with the same name. Solaris lists those as zone/link in the global
// zone. SmartOS lists them as z<zone ID>_link, which is changed to zone/link, since the ID is a new one
// each time the zone boots.
//
// On Solaris the counters of "link" start when the link is created, and those of the device (the
// kstat "phys") when the driver attaches. A physical link reports the counters of its device. On
// illumos the two are the same counters.
//
// A zone that shares the IP stack of the global zone has no links, but it does see the devices. It
// reports those, except VNICs, since they can belong to any zone.
func sunosLinkCounters(ctx context.Context, run sunosRunner, solaris bool) ([]IOCountersStat, error) {
	device := "mac"
	if solaris {
		device = "phys"
	}
	out, err := run(ctx, "kstat", "-c", "net", "-p", "link:::"+sunosLinkStats, "::"+device+":"+sunosLinkStats)
	if err != nil {
		return nil, fmt.Errorf("cannot execute kstat: %w", err)
	}

	links := make(map[string]IOCountersStat)
	devices := make(map[string]IOCountersStat)
	zones := make(map[string]string)
	var names, deviceNames []string
	for _, line := range strings.Split(string(out), "\n") {
		// module:instance:name:statistic<TAB>value
		fields := kstatSplit.Split(strings.TrimSpace(line), -1)
		if len(fields) != 5 {
			continue
		}
		module, instance, name, stat, value := fields[0], fields[1], fields[2], fields[3], fields[4]
		counters := links
		if module != "link" {
			name = module + instance
			counters = devices
			if _, ok := devices[name]; !ok && module != "vnic" {
				devices[name] = IOCountersStat{}
				deviceNames = append(deviceNames, name)
			}
		} else if _, ok := links[name]; !ok {
			links[name] = IOCountersStat{}
			names = append(names, name)
		}
		if stat == "zonename" {
			zones[name] = value
			continue
		}
		count, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("cannot parse %s of %s: %w", stat, name, err)
		}
		nic := counters[name]
		switch stat {
		case "rbytes64":
			nic.BytesRecv = count
		case "ipackets64":
			nic.PacketsRecv = count
		case "ierrors":
			nic.Errin = count
		case "idrops64", "dl_idrops":
			nic.Dropin = count
		case "obytes64":
			nic.BytesSent = count
		case "opackets64":
			nic.PacketsSent = count
		case "oerrors":
			nic.Errout = count
		case "odrops64", "dl_odrops":
			nic.Dropout = count
		}
		counters[name] = nic
	}

	if len(names) == 0 {
		names, links = deviceNames, devices
	}

	var deviceOf map[string]string
	if solaris {
		deviceOf = sunosLinkDevices(ctx, run)
	}

	ret := make([]IOCountersStat, 0, len(names))
	for _, name := range names {
		nic := links[name]
		if dev, ok := devices[deviceOf[name]]; ok {
			nic = dev
		}
		nic.Name = name
		if m := sunosZoneLink.FindStringSubmatch(name); m != nil && zones[name] != "" && zones[name] != "global" {
			nic.Name = zones[name] + "/" + m[1]
		}
		ret = append(ret, nic)
	}
	return ret, nil
}

// sunosLinkDevices maps each physical link to its device, such as net0 to vioif0. It returns nil when
// dladm(8) fails.
func sunosLinkDevices(ctx context.Context, run sunosRunner) map[string]string {
	out, err := run(ctx, "/usr/sbin/dladm", "show-phys", "-p", "-o", "link,device")
	if err != nil {
		return nil
	}
	ret := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		if link, device, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			ret[link] = device
		}
	}
	return ret
}
