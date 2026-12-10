package host

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// eol maps "ID VERSION_ID" to the date standard (free) security support ends.
// Sources: each vendor's published lifecycle page, cited in the check refs.
// The table is dated; a release newer than this table may be missing, while a
// release older than the oldest row of its distribution is always past end of
// support and fails. Every row was re-verified on 2026-10-13 against the
// vendors' published schedules (Canonical, Debian, Red Hat, CentOS, Rocky,
// AlmaLinux, Oracle, Fedora, Amazon) as collected by endoflife.date, with the
// Fedora 44 date from Fedora's own schedule (fedorapeople.org f-44 key
// tasks). Fedora dates are provisional until the release two versions later
// ships; re-check them when the table is next refreshed.
//
// Added on 2026-12-09, each read from the vendor's own page on that day:
// Alpine from alpinelinux.org/releases (end of support per branch); SUSE
// Linux Enterprise Server from suse.com/lifecycle (end of general support
// per service pack; paid LTSS is not counted); openSUSE Leap 15 from
// en.opensuse.org/Lifetime; Ubuntu 26.10 from ubuntu.com/about/release-cycle,
// which gives the month only (July 2027), so the first day of that month is
// used. Left out because no vendor date could be read: Fedora 45 (Fedora's
// schedule pages refused automated reading) and openSUSE Leap 16.0 (the
// vendor states only "at least October 2027"). Releases that are left out
// are reported as not in the table, never as supported.
//
// Corrected on 2026-12-09: Fedora 43 from 2026-12-09 to 2026-12-01. The
// earlier date came from a schedule drawn up before Fedora 45 shipped. A
// Fedora release ends four weeks after the release two versions later, and
// endoflife.date records Fedora 45 as released on 2026-11-03 and Fedora 43
// as ending on 2026-12-01. Fedora's own schedule pages (fedorapeople.org,
// docs.fedoraproject.org, bodhi) still refused automated reading that day,
// so this row and the Fedora 44 row rest on that one collector, and Fedora
// 45 stays out of the table until a Fedora page can be read.
var eol = map[string]string{
	"ubuntu 16.04": "2021-04-02", "ubuntu 18.04": "2023-05-31", "ubuntu 20.04": "2025-05-31",
	"ubuntu 20.10": "2021-07-22", "ubuntu 21.04": "2022-01-20", "ubuntu 21.10": "2022-07-14",
	"ubuntu 22.04": "2027-06-01", "ubuntu 22.10": "2023-07-20", "ubuntu 23.04": "2024-01-20",
	"ubuntu 23.10": "2024-07-12", "ubuntu 24.04": "2029-05-31", "ubuntu 24.10": "2025-07-10",
	"ubuntu 25.04": "2026-01-17", "ubuntu 25.10": "2026-07-01", "ubuntu 26.04": "2031-05-31",
	"ubuntu 26.10": "2027-07-01",
	"debian 9":     "2022-06-30", "debian 10": "2024-06-30", "debian 11": "2026-08-31", "debian 12": "2028-06-30", "debian 13": "2030-06-30",
	// CentOS Linux 7 and 8; CentOS Stream 9 reports ID centos as well.
	"centos 7": "2024-06-30", "centos 8": "2021-12-31", "centos 9": "2027-05-31", "centos 10": "2030-05-31",
	"rhel 7": "2024-06-30", "rhel 8": "2029-05-31", "rhel 9": "2032-05-31", "rhel 10": "2035-05-31",
	"rocky 8": "2029-05-31", "rocky 9": "2032-05-31", "rocky 10": "2035-05-31",
	"almalinux 8": "2029-05-31", "almalinux 9": "2032-05-31", "almalinux 10": "2035-05-31",
	"ol 7": "2024-12-31", "ol 8": "2029-07-31", "ol 9": "2032-06-30", "ol 10": "2035-06-30",
	"fedora 39": "2024-11-26", "fedora 40": "2025-05-13", "fedora 41": "2025-12-15", "fedora 42": "2026-05-27",
	"fedora 43": "2026-12-01", "fedora 44": "2027-06-02",
	"amzn 2018.03": "2023-12-31", "amzn 2": "2026-06-30", "amzn 2023": "2029-06-30",
	// Alpine: VERSION_ID is x.y.z; the branch x.y decides (see minorOnly).
	"alpine 3.17": "2024-11-22", "alpine 3.18": "2025-05-09", "alpine 3.19": "2025-11-01", "alpine 3.20": "2026-04-01",
	"alpine 3.21": "2026-11-01", "alpine 3.22": "2027-05-01", "alpine 3.23": "2027-11-01", "alpine 3.24": "2028-06-01",
	"alpine 3.25": "2028-11-01",
	// SUSE Linux Enterprise Server: VERSION_ID is <major>.<service pack>, or
	// the bare major for the first release.
	"sles 12.3": "2019-06-30", "sles 12.4": "2020-06-30", "sles 12.5": "2024-10-31",
	"sles 15": "2019-12-31", "sles 15.1": "2021-01-31", "sles 15.2": "2021-12-31", "sles 15.3": "2022-12-31",
	"sles 15.4": "2023-12-31", "sles 15.5": "2024-12-31", "sles 15.6": "2025-12-31", "sles 15.7": "2031-07-31",
	"sles 16.0": "2027-11-30", "sles 16.1": "2028-11-30",
	"opensuse-leap 15.0": "2019-12-03", "opensuse-leap 15.1": "2021-02-02", "opensuse-leap 15.2": "2022-01-04",
	"opensuse-leap 15.3": "2022-12-31", "opensuse-leap 15.4": "2023-12-31", "opensuse-leap 15.5": "2024-12-31",
	"opensuse-leap 15.6": "2026-04-30",
}

// EOLTableDate is printed in reports so readers know how fresh the table is.
const EOLTableDate = "2026-12-09"

// eolWarnDays is how close to end of support a release starts to fail, so
// there is time to plan the upgrade.
const eolWarnDays = 90

// majorOnly lists distributions whose support depends on the major version.
var majorOnly = map[string]bool{"centos": true, "rhel": true, "rocky": true, "almalinux": true, "ol": true, "debian": true}

// minorOnly lists distributions whose support depends on major.minor.
var minorOnly = map[string]bool{"alpine": true}

// hasRows reports whether the table knows the distribution at all.
func hasRows(id string) bool {
	for k := range eol {
		if rid, _, _ := strings.Cut(k, " "); rid == id {
			return true
		}
	}
	return false
}

var ubuntuVersion = regexp.MustCompile(`^[0-9]{2}\.(04|10)$`)

// osEOLRelease looks up the release described by os-release. When ID has no
// row at all it tries ID_LIKE, but only where the version numbers are known
// to mean the same thing:
//
//   - "rhel": rebuilds of Red Hat Enterprise Linux keep its major version, so
//     the RHEL rows apply in full.
//   - "ubuntu": used only when VERSION_ID is an Ubuntu version with its own
//     row (for example Pop!_OS 22.04). Nothing is inferred for other values,
//     because derivatives such as Linux Mint number their releases their own way.
//
// "debian" is not used: Devuan 5 and LMDE 6 are not Debian 5 and 6. via names
// the distribution whose rows were used, or is empty for a direct match.
func osEOLRelease(osr map[string]string, now time.Time) (end string, bad, known bool, daysLeft int, via string) {
	id, ver := osr["ID"], osr["VERSION_ID"]
	if hasRows(id) {
		end, bad, known, daysLeft = osEOL(id, ver, now)
		return end, bad, known, daysLeft, ""
	}
	for _, like := range strings.Fields(osr["ID_LIKE"]) {
		switch {
		case like == "rhel":
			if end, bad, known, daysLeft = osEOL("rhel", ver, now); known {
				return end, bad, known, daysLeft, "rhel"
			}
		case like == "ubuntu" && ubuntuVersion.MatchString(ver) && eol["ubuntu "+ver] != "":
			end, bad, known, daysLeft = osEOL("ubuntu", ver, now)
			return end, bad, known, daysLeft, "ubuntu"
		}
	}
	return "", false, false, 0, ""
}

// osEOL looks up one release. It returns the end date, whether the release
// is past (or within eolWarnDays of) end of support, and whether the result
// is known. A release older than every row for its distribution is reported
// as past end of support without a date.
func osEOL(id, ver string, now time.Time) (end string, bad, known bool, daysLeft int) {
	if majorOnly[id] {
		ver = strings.SplitN(ver, ".", 2)[0]
	}
	if p := strings.Split(ver, "."); minorOnly[id] && len(p) > 2 {
		ver = p[0] + "." + p[1]
	}
	if e, ok := eol[id+" "+ver]; ok {
		d, err := time.Parse("2006-01-02", e)
		if err != nil {
			return "", false, false, 0
		}
		left := d.Sub(now)
		return e, left < eolWarnDays*24*time.Hour, true, int(left.Hours() / 24)
	}
	// Amazon Linux 1 used year.month versions; 2018.03 was the last, so any
	// earlier one (2017.09, 2016.09, ...) is past end of support. Comparing
	// against the oldest row would fail here, because "2" sorts before them.
	if id == "amzn" && amznYear.MatchString(ver) && versionLess(ver, "2018.03") {
		return "", true, true, 0
	}
	oldest := ""
	for k := range eol {
		if rid, rv, _ := strings.Cut(k, " "); rid == id && (oldest == "" || versionLess(rv, oldest)) {
			oldest = rv
		}
	}
	if oldest != "" && ver != "" && versionLess(ver, oldest) {
		return "", true, true, 0
	}
	return "", false, false, 0
}

var amznYear = regexp.MustCompile(`^20[01][0-9]\.[0-9]{2}$`)

// versionLess compares dotted numeric versions ("16.04" < "18.04", "9" < "10").
// A non-numeric component makes the comparison false.
func versionLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y int
		if i < len(as) {
			n, err := strconv.Atoi(as[i])
			if err != nil {
				return false
			}
			x = n
		}
		if i < len(bs) {
			n, err := strconv.Atoi(bs[i])
			if err != nil {
				return false
			}
			y = n
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func init() {
	check.Register(&check.Check{
		ID:        "HOST-OS-001",
		Title:     "Operating System Past End of Security Support",
		Domain:    check.DomainHost,
		Severity:  check.High,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks whether the Linux distribution release still receives free security updates.",
		Rationale: "Once a release reaches end of life, newly discovered vulnerabilities are never fixed. Every later CVE in the kernel, OpenSSL or the web server stays open forever.",
		Detection: "Reads ID and VERSION_ID from /etc/os-release and looks them up in a dated table of free vendor security-support dates, including Debian LTS (table date " + EOLTableDate + "). A distribution without rows of its own is matched through ID_LIKE only when it is a rebuild of Red Hat Enterprise Linux, or reports an Ubuntu version that has a row. Releases older than the oldest table row for their distribution fail. Releases within 90 days of end of life also fail, so there is time to plan the upgrade.",
		Fix:       "Plan an upgrade to a supported release (for example do-release-upgrade on Ubuntu, or a fresh install and migration). Paid extended support (Ubuntu Pro, RHEL ELS) is an alternative while migrating.",
		Verify:    "cat /etc/os-release  and compare with the vendor lifecycle page.",
		Refs: []check.Ref{
			{Title: "Ubuntu release cycle", URL: "https://ubuntu.com/about/release-cycle"},
			{Title: "Debian releases and LTS", URL: "https://wiki.debian.org/LTS"},
			{Title: "Red Hat Enterprise Linux life cycle", URL: "https://access.redhat.com/support/policy/updates/errata"},
			{Title: "endoflife.date (community-maintained lifecycle data)", URL: "https://endoflife.date/"}},
		Standards: check.Standards{CWE: []string{"CWE-1104"}, OWASP: []string{"A03:2025"}, NIST: []string{"SA-22", "SI-2"}, CISTopic: "Supported operating system versions"},
		Run: func(_ context.Context, s sys.System) []check.Result {
			osr := collect.OSRelease(s)
			id, ver := osr["ID"], osr["VERSION_ID"]
			if id == "" {
				return []check.Result{check.SkipR("os-release", "Distribution could not be identified")}
			}
			name := osr["PRETTY_NAME"]
			if name == "" {
				name = id + " " + ver
			}
			end, bad, known, left, via := osEOLRelease(osr, time.Now())
			if via != "" {
				name += " (matched through ID_LIKE=" + via + ")"
			}
			switch {
			case !known:
				return []check.Result{check.SkipR(name, "Release not in the end-of-life table (dated "+EOLTableDate+")")}
			case bad && end == "":
				return []check.Result{check.FailR(name, "Release is older than every supported release in the end-of-life table (dated "+EOLTableDate+"), so security support has ended")}
			case bad && left < 0:
				return []check.Result{check.FailR(name, "Security support ended on "+end)}
			case bad:
				return []check.Result{check.FailR(name, fmt.Sprintf("Security support ends on %s (in %d days, within the %d-day planning window)", end, left, eolWarnDays))}
			}
			return []check.Result{check.PassR(name, "Supported until "+end)}
		},
	})

	check.Register(&check.Check{
		ID:        "HOST-PKG-001",
		Title:     "Security Updates Waiting to Be Installed",
		Domain:    check.DomainHost,
		Severity:  check.High,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks the package manager for published security updates that are not installed yet.",
		Rationale: "Most real-world compromises use vulnerabilities for which a fix was already available. Pending security updates are known, public weaknesses.",
		Detection: "Runs the package manager offline and read-only: apt-get -s dist-upgrade (a simulation that takes no lock and writes no cache), or dnf/yum -C updateinfo --security (cache only). Cache only keeps dnf and yum off the network, but they may still append to their own log files under /var/log and briefly hold their metadata lock, as any dnf or yum command does. Nothing is downloaded or installed, so the answer is as fresh as the last metadata refresh. Lines that come from a security repository are counted. Incomplete when the package manager fails or its metadata cache is missing.",
		Fix:       "Debian/Ubuntu: apt-get update && apt-get upgrade . RHEL family: dnf upgrade --security . Consider unattended-upgrades or dnf-automatic for security patches.",
		Verify:    "Re-run openvapt; this check should pass.",
		Refs: []check.Ref{
			{Title: "NIST SP 800-40 Rev. 4, Guide to Enterprise Patch Management Planning", URL: "https://csrc.nist.gov/pubs/sp/800/40/r4/final"},
			{Title: "Debian, UnattendedUpgrades", URL: "https://wiki.debian.org/UnattendedUpgrades"}},
		Standards: check.Standards{CWE: []string{"CWE-1104"}, OWASP: []string{"A03:2025"}, NIST: []string{"SI-2", "RA-5"}, CISTopic: "Patch management: install security updates"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			// A simulated dist-upgrade, not upgrade: an update that needs a new
			// package (every new linux-image ABI) is "kept back" by upgrade and
			// has no Inst line there, so a host missing kernel updates passed.
			out, err := s.Run(ctx, "apt-get", sys.AptSimulate...)
			switch {
			case err == nil:
				var sec []string
				for _, line := range strings.Split(out, "\n") {
					if strings.HasPrefix(line, "Inst ") && strings.Contains(strings.ToLower(line), "security") {
						f := strings.Fields(line)
						if len(f) > 1 {
							sec = append(sec, f[1])
						}
					}
				}
				if len(sec) > 0 {
					return []check.Result{check.FailR("apt", fmt.Sprintf("%d security updates pending", len(sec)), firstN(sec, 30)...)}
				}
				return []check.Result{check.PassR("apt", "No pending security updates (based on the last apt-get update)")}
			case !commandMissing(err):
				return []check.Result{check.IncompleteR("apt", "apt-get could not simulate an upgrade, so pending security updates are unknown ("+firstLine(out, err)+")")}
			}
			for _, cmd := range [][]string{{"dnf", "-q", "-C", "updateinfo", "list", "--security"}, {"yum", "-q", "-C", "updateinfo", "list", "security"}} {
				out, err := s.Run(ctx, cmd[0], cmd[1:]...)
				if commandMissing(err) {
					continue
				}
				if err != nil {
					// -C (cache only) keeps the scan off the network; without a
					// metadata cache the answer is unknown, never a pass.
					if l := strings.ToLower(out); strings.Contains(l, "cache-only") || strings.Contains(l, "no cache") || strings.Contains(l, "cache only") {
						return []check.Result{check.IncompleteR(cmd[0], "The "+cmd[0]+" metadata cache is missing or partial, and OpenVAPT never downloads it, so pending security advisories are unknown. Run  "+cmd[0]+" makecache  and scan again.")}
					}
					return []check.Result{check.IncompleteR(cmd[0], cmd[0]+" could not list security advisories from its local cache, so pending security advisories are unknown ("+firstLine(out, err)+")")}
				}
				var sec []string
				for _, line := range strings.Split(out, "\n") {
					// Only advisory lines count ("ALSA-2024:1234 Important/Sec. pkg"),
					// never the header or a footer dnf may print.
					if f := strings.Fields(line); len(f) >= 3 && advisoryIDRe.MatchString(f[0]) {
						sec = append(sec, f[0]+" "+f[2])
					}
				}
				if len(sec) > 0 {
					return []check.Result{check.FailR(cmd[0], fmt.Sprintf("%d security advisories pending", len(sec)), firstN(sec, 30)...)}
				}
				return []check.Result{check.PassR(cmd[0], "No pending security advisories (based on the cached repository metadata)")}
			}
			return []check.Result{check.SkipR("packages", "No supported package manager found (apt, dnf, yum)")}
		},
	})
}

// commandMissing reports whether a command is simply not installed (or, in
// a dry run or an in-memory lab, not provided), as opposed to having run
// and failed.
func commandMissing(err error) bool {
	return errors.Is(err, sys.ErrNotFound) || errors.Is(err, fs.ErrNotExist)
}

// firstLine is the first non-empty output line of a failed command, or the
// error itself, for an Incomplete message.
func firstLine(out string, err error) string {
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if len(l) > 160 {
				l = l[:160]
			}
			return l
		}
	}
	return err.Error()
}

// advisoryIDRe matches vendor advisory ids such as RHSA-2024:1234,
// ALSA-2024:5678, RLSA-2024:1 or FEDORA-2024-abcdef.
var advisoryIDRe = regexp.MustCompile(`^[A-Z]{2,10}-\d{4}[:-][0-9a-zA-Z]+$`)

func firstN(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(in[:n:n], fmt.Sprintf("... and %d more", len(in)-n))
}
