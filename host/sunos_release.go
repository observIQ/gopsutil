// SPDX-License-Identifier: BSD-3-Clause
package host

import (
	"regexp"
	"strings"
)

// sunosPlatform returns the distribution name from the contents of /etc/release.
func sunosPlatform(release string) string {
	s := strings.TrimSpace(release)
	switch {
	case s == "":
		return ""
	case strings.HasPrefix(s, "SmartOS"):
		return "SmartOS"
	case strings.HasPrefix(s, "OpenIndiana"):
		return "OpenIndiana"
	case strings.HasPrefix(s, "OmniOS"):
		return "OmniOS"
	case strings.HasPrefix(s, "Open Storage"):
		return "NexentaStor"
	case strings.HasPrefix(s, "Solaris"), strings.HasPrefix(s, "Oracle Solaris"):
		return "Solaris"
	default:
		return strings.Fields(s)[0]
	}
}

// The version in the first line of /etc/release, per distribution:
//
//	Oracle Solaris 11.4 X86
//	OmniOS v11 r151060
//	OpenIndiana Hipster 2026.10 (powered by illumos)
//	SmartOS 20261207T202507Z x86_64
var sunosReleaseVersion = map[string]*regexp.Regexp{
	"Solaris":     regexp.MustCompile(`^(?:Oracle )?Solaris (\d+(?:\.\d+)*)`),
	"OmniOS":      regexp.MustCompile(`^OmniOS v\d+ (r\d+\S*)`),
	"OpenIndiana": regexp.MustCompile(`^OpenIndiana (?:[A-Z][a-z]+ )?(\S*\d\S*)`),
	"SmartOS":     regexp.MustCompile(`^SmartOS (\d{8}T\d{6}Z)`),
}

// Tribblix writes its updates as "Tribblix m41 update 2", and that release's version as m41.2.
var tribblixRelease = regexp.MustCompile(`^Tribblix (m\d\S*)(?: update (\d+))?`)

// sunosPlatformVersion returns the release of the distribution, as PlatformInformation does on Linux.
// It comes from /etc/os-release, which not every distribution has, or else from /etc/release. Without a
// version in either, it is unameVersion, the kernel build that `uname -v` prints.
func sunosPlatformVersion(platform, release, osRelease, unameVersion string) string {
	if v := sunosOSReleaseVersion(osRelease); v != "" {
		return v
	}
	line, _, _ := strings.Cut(strings.TrimSpace(release), "\n")
	if re, ok := sunosReleaseVersion[platform]; ok {
		if m := re.FindStringSubmatch(line); m != nil {
			return m[1]
		}
	}
	switch platform {
	case "Tribblix":
		if m := tribblixRelease.FindStringSubmatch(line); m != nil {
			if m[2] != "" {
				return m[1] + "." + m[2]
			}
			return m[1]
		}
	case "SmartOS":
		// A zone's /etc/release has no version. The zone runs on the platform image that uname names.
		return strings.TrimPrefix(unameVersion, "joyent_")
	}
	return unameVersion
}

// sunosOSReleaseVersion returns VERSION_ID, or else VERSION, from the contents of /etc/os-release.
func sunosOSReleaseVersion(osRelease string) string {
	vals := map[string]string{}
	for _, line := range strings.Split(osRelease, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			vals[k] = strings.Trim(v, `"'`)
		}
	}
	if v := vals["VERSION_ID"]; v != "" {
		return v
	}
	return vals["VERSION"]
}
