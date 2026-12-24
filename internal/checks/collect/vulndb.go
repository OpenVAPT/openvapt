package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/openvapt/openvapt/internal/sys"
	"github.com/openvapt/openvapt/internal/vulndb"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type Installed struct {
	Ecosystem string
	Package   string
	Version   string
	// Source and SourceVersion name the source package when it differs from
	// Package. OSV files Debian, Ubuntu and Rocky advisories under the source
	// name (openssh), never the binary name (openssh-server).
	Source        string
	SourceVersion string
	// SourceOnly is set where the feed never uses binary names (dpkg), so a
	// binary sharing a name with an unrelated source is not compared.
	SourceOnly bool
	// BinaryOnly is set where the feed names every binary package with its own
	// fixed version (Red Hat, SUSE), so Source only groups findings.
	BinaryOnly bool
	// Stream is the rpm module stream (nodejs:14) the package was built from.
	Stream string
	// Layer names the container image layer an item was read from.
	Layer string
	Path  string
	// Heuristic marks a version read from a file header or comment rather
	// than a package manager record, so a match is weaker evidence.
	Heuristic bool
}

// Matcher labels how an inventory item's version was established, so a CVE
// finding can say "exact version", "range" or "heuristic" in its evidence.
func (i Installed) Matcher(rangeMatcher string) string {
	// An approximate comparison stays visible under the heuristic labels:
	// it is a second, separate reason to weigh the match.
	approx := ""
	if rangeMatcher == vulndb.MatcherApproximate {
		approx = "; " + vulndb.MatcherApproximate
	}
	if i.Layer != "" {
		return "heuristic (image layer: a later layer may hold a newer version)" + approx
	}
	if i.Heuristic {
		return "heuristic (version read from a file header)" + approx
	}
	return rangeMatcher
}

// VersionsNotUnderstood lists the inventory items whose version is not in
// the form the comparator for their ecosystem orders exactly (an Alpine
// version outside the apk form, a PyPI version outside PEP 440). Their
// comparisons are approximations, so a check that found no advisory for
// them has not established that they are clean: it must report Incomplete,
// with this list as evidence, instead of a plain Pass.
func VersionsNotUnderstood(items []Installed) []string {
	var out []string
	seen := map[string]bool{}
	for _, i := range items {
		for _, nv := range i.Names() {
			if vulndb.VersionUnderstood(i.Ecosystem, nv[1]) {
				continue
			}
			line := nv[0] + " " + nv[1] + " (" + i.Ecosystem + ")"
			if i.Layer != "" {
				line += " in layer " + i.Layer
			}
			if !seen[line] {
				seen[line] = true
				out = append(out, line)
			}
		}
	}
	return out
}

// ApproximateNote is the Incomplete message and evidence for a CVE check
// whose inventory holds versions the comparator could not order exactly.
func ApproximateNote(unparsed []string) (string, []string) {
	msg := fmt.Sprintf("%d installed version(s) are in a form the version comparator does not recognise; they were compared by their leading numbers only, so advisories for them may have been missed", len(unparsed))
	if len(unparsed) > 10 {
		unparsed = append(append([]string{}, unparsed[:10]...), fmt.Sprintf("... and %d more", len(unparsed)-10))
	}
	return msg, unparsed
}

// Names returns each name and version this item can be matched under.
func (i Installed) Names() [][2]string {
	out := [][2]string{{i.Package, i.Version}}
	if i.BinaryOnly {
		return out
	}
	if i.Source != "" && i.Source != i.Package {
		v := i.SourceVersion
		if v == "" {
			v = i.Version
		}
		if i.SourceOnly {
			return [][2]string{{i.Source, v}}
		}
		out = append(out, [2]string{i.Source, v})
	}
	return out
}

// rpmSource splits openssh-8.7p1-38.el9.src.rpm into openssh and 8.7p1-38.el9.
func rpmSource(rpm string) (name, versionRelease string) {
	base, ok := strings.CutSuffix(rpm, ".src.rpm")
	if !ok {
		return "", ""
	}
	parts := strings.Split(base, "-")
	if len(parts) < 3 {
		return "", ""
	}
	n := len(parts) - 2
	return strings.Join(parts[:n], "-"), parts[n] + "-" + parts[n+1]
}

// resolveRPMSources gives each item the epoch-qualified source version.
// SOURCERPM has no epoch and a subpackage may carry its own version and epoch
// (perl-Carp under perl), so the epoch comes from a sibling built at the
// source's own version. With no such sibling the source name is dropped: a
// missed match beats comparing the wrong version.
func resolveRPMSources(items []Installed) {
	epochs := map[string]string{}
	for _, i := range items {
		if e, vr, ok := strings.Cut(i.Version, ":"); ok && vr == i.SourceVersion {
			epochs[i.Source+"\x00"+vr] = e
		}
	}
	for n := range items {
		i := &items[n]
		if i.Source == "" {
			continue
		}
		if e, ok := epochs[i.Source+"\x00"+i.SourceVersion]; ok {
			i.SourceVersion = e + ":" + i.SourceVersion
		} else {
			i.Source, i.SourceVersion = "", ""
		}
	}
}

// unsignedKernel maps a signed kernel source to the name advisories use:
// linux-signed-hwe-5.15 is linux-hwe-5.15, and Debian's architecture forms
// (linux-signed-amd64) and plain linux-signed are linux.
func unsignedKernel(src string) (string, bool) {
	if src == "linux-signed" {
		return "linux", true
	}
	rest, ok := strings.CutPrefix(src, "linux-signed-")
	if !ok {
		return "", false
	}
	switch rest {
	case "amd64", "arm64", "i386", "ppc64el", "s390x":
		return "linux", true
	}
	return "linux-" + rest, true
}

var releaseNumber = regexp.MustCompile(`^\d+(\.\d+)?$`)

// Ecosystem names the release whose advisories apply to the host an
// os-release file describes, or "" when that is not certain. ID_LIKE is never
// used: a distribution that resembles another numbers its packages itself.
func Ecosystem(m map[string]string) string {
	v := m["VERSION_ID"]
	switch m["ID"] {
	case "debian":
		return "Debian:" + strings.Split(v, ".")[0]
	case "ubuntu":
		if strings.Contains(strings.ToLower(m["PRETTY_NAME"]), "lts") {
			return "Ubuntu:" + v + ":LTS"
		}
		return "Ubuntu:" + v
	case "alpine":
		// Edge reports a version such as 3.23_alpha20250101, which no feed names.
		if p := strings.Split(v, "."); len(p) >= 2 && !strings.Contains(v, "_") {
			return "Alpine:v" + p[0] + "." + p[1]
		}
		return ""
	case "almalinux":
		return "AlmaLinux:" + strings.Split(v, ".")[0]
	case "rocky":
		return "Rocky Linux:" + strings.Split(v, ".")[0]
	case "rhel":
		// A variant such as CoreOS takes its packages from another product.
		if releaseNumber.MatchString(v) && m["VARIANT_ID"] == "" {
			return "Red Hat:enterprise_linux:" + strings.Split(v, ".")[0]
		}
	case "sles", "sles_sap", "sled":
		return suseEcosystem(m)
	case "sle-micro", "suse-microos":
		if releaseNumber.MatchString(v) && strings.HasPrefix(v, "5.") {
			return "SUSE:Linux Enterprise Micro " + v
		}
	case "sl-micro":
		if releaseNumber.MatchString(v) {
			return "SUSE:Linux Micro " + v
		}
	case "opensuse-leap":
		if releaseNumber.MatchString(v) {
			return "openSUSE:Leap " + v
		}
	}
	return ""
}

// suseEcosystem maps SUSE Linux Enterprise. Up to release 15 VERSION_ID is
// <major>.<service pack>. From release 16 every product, SUSE Linux Micro
// included, reports the same ID and VERSION_ID, and VARIANT_ID with the
// SUSE_SUPPORT_PRODUCT fields tells them apart
// (https://documentation.suse.com/sles/16.0/html/SLE-os-identification/).
func suseEcosystem(m map[string]string) string {
	v := m["VERSION_ID"]
	if !releaseNumber.MatchString(v) {
		return ""
	}
	major, sp, _ := strings.Cut(v, ".")
	if major == "12" || major == "15" {
		if sp != "" && sp != "0" {
			major += " SP" + sp
		}
		return "SUSE:Linux Enterprise " + major
	}
	switch m["VARIANT_ID"] {
	case "", "server", "server-sap":
		if p := m["SUSE_SUPPORT_PRODUCT"]; p == "" || strings.HasPrefix(p, "SUSE Linux Enterprise Server") {
			return "SUSE:Linux Enterprise " + v
		}
	case "transactional":
		if p := m["SUSE_SUPPORT_PRODUCT_VERSION"]; m["SUSE_SUPPORT_PRODUCT"] == "SUSE Linux Micro" && releaseNumber.MatchString(p) {
			return "SUSE:Linux Micro " + p
		}
	}
	return ""
}

// ReleaseGap says in plain words why Ecosystem has no answer for a host, or
// "" when it has one or the release is unknown.
func ReleaseGap(m map[string]string) string {
	if m["ID"] == "" || Ecosystem(m) != "" {
		return ""
	}
	switch m["ID"] {
	case "centos":
		return "No advisory feed in the snapshot covers CentOS, and CentOS Stream numbers its packages separately from Red Hat Enterprise Linux, so installed packages were not compared"
	case "opensuse-tumbleweed":
		return "openSUSE Tumbleweed changes every day and the snapshot does not cover it, so installed packages were not compared"
	case "rhel", "sles", "sles_sap", "sled", "sle_hpc", "sle-micro", "suse-microos", "sl-micro":
		return "The exact Red Hat or SUSE product and release could not be told from /etc/os-release, so installed packages were not compared"
	}
	return "The snapshot does not cover this Linux distribution, so installed packages were not compared"
}

// CoverageNotes are evidence lines on what a comparison for the ecosystem does
// and does not show. A clean result carries them as well as a finding.
func CoverageNotes(eco string) []string {
	switch {
	case strings.HasPrefix(eco, "Ubuntu:"):
		return []string{
			"Compared with the Ubuntu archive and with the fixes that Canonical publishes only through Ubuntu Pro. FIPS and Realtime packages of Ubuntu Pro have versions of their own, so a finding for one can be wrong: check the Ubuntu security notice.",
		}
	case strings.HasPrefix(eco, "Red Hat:"):
		return []string{
			"Compared with the errata of the main Red Hat Enterprise Linux release. A host kept on an older minor release by an extended support subscription can hold a fix under another version, or lack one published only for that subscription: check the erratum.",
			"Other Red Hat products on this host, such as OpenShift or Fast Datapath, were not compared.",
		}
	case strings.HasPrefix(eco, "SUSE:"), strings.HasPrefix(eco, "openSUSE:"):
		return []string{
			"Compared with the advisories of every module of this SUSE release, including long term support ones, which can need a subscription.",
			"SUSE gives no rating in this feed: severity is the highest that other publishers in the snapshot give the same CVE. Advisories nobody rates are counted by HOST-CVE-004 as unrated.",
		}
	}
	return nil
}

// DpkgInstalled reports whether a dpkg Status line, "want flag status", means
// that the files of the package are on disk. The first word is only what the
// administrator asked for: apt-mark hold writes "hold ok installed".
func DpkgInstalled(status string) bool {
	f := strings.Fields(status)
	if len(f) != 3 {
		return false
	}
	switch f[2] {
	case "installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending":
		return true
	}
	return false
}

// parseDpkgStatus lists installed packages from a dpkg status file.
func parseDpkgStatus(text, eco, path string) []Installed {
	var out []Installed
	for _, block := range strings.Split(text, "\n\n") {
		m := map[string]string{}
		for _, l := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && !strings.HasPrefix(l, " ") {
				m[k] = strings.TrimSpace(v)
			}
		}
		if DpkgInstalled(m["Status"]) && m["Package"] != "" && m["Version"] != "" {
			// Source is "name" or "name (version)", absent when equal to Package.
			src, ver, _ := strings.Cut(m["Source"], " (")
			src, ver = strings.TrimSpace(src), strings.TrimSuffix(ver, ")")
			if kernel, ok := unsignedKernel(src); ok {
				src, ver = kernel, m["Version"] // advisories use the unsigned name and binary version
			}
			out = append(out, Installed{Ecosystem: eco, Package: m["Package"], Version: m["Version"], Source: src, SourceVersion: ver, SourceOnly: true, Path: path})
		}
	}
	return out
}

// parseApkInstalled lists packages from an apk database. Blocks hold one
// field per line; advisories use the origin (source) package name.
func parseApkInstalled(text, eco, path string) []Installed {
	var out []Installed
	for _, block := range strings.Split(text, "\n\n") {
		m := map[string]string{}
		for _, l := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && len(k) == 1 {
				m[k] = v
			}
		}
		if m["P"] != "" && m["V"] != "" {
			out = append(out, Installed{Ecosystem: eco, Package: m["P"], Version: m["V"], Source: m["o"], SourceOnly: true, Path: path})
		}
	}
	return out
}

func HostInventory(ctx context.Context, s sys.System) ([]Installed, bool) {
	eco := Ecosystem(OSRelease(s))
	if eco == "" {
		return nil, false
	}
	var out []Installed
	if strings.HasPrefix(eco, "Debian:") || strings.HasPrefix(eco, "Ubuntu:") {
		r, e := s.ReadFile(ctx, "/var/lib/dpkg/status")
		if e != nil {
			return nil, false
		}
		out = parseDpkgStatus(string(r.Data), eco, "/var/lib/dpkg/status")
		return out, r.Complete && len(out) > 0
	}
	if strings.HasPrefix(eco, "Alpine:") {
		r, e := s.ReadFile(ctx, "/lib/apk/db/installed")
		if e != nil {
			return nil, false
		}
		out = parseApkInstalled(string(r.Data), eco, "/lib/apk/db/installed")
		return out, r.Complete && len(out) > 0
	}
	if strings.HasPrefix(eco, "SUSE:") || strings.HasPrefix(eco, "openSUSE:") {
		// The rpm of SUSE releases 12 and 15 has no module label field and
		// would refuse the longer query below. Neither extra field is needed.
		v, e := s.Run(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n")
		if e != nil {
			return nil, false
		}
		for _, l := range strings.Split(v, "\n") {
			if name, version, ok := strings.Cut(l, "\t"); ok && name != "" && version != "" {
				out = append(out, Installed{Ecosystem: eco, Package: name, Version: version, BinaryOnly: true, Path: "rpm database"})
			}
		}
		return out, len(out) > 0
	}
	redHat := strings.HasPrefix(eco, "Red Hat:")
	if redHat || strings.HasPrefix(eco, "AlmaLinux:") || strings.HasPrefix(eco, "Rocky Linux:") {
		v, e := s.Run(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n")
		if e != nil {
			return nil, false
		}
		for _, l := range strings.Split(v, "\n") {
			f := strings.Split(l, "\t")
			if len(f) >= 2 && f[0] != "" && f[1] != "" {
				i := Installed{Ecosystem: eco, Package: f[0], Version: f[1], BinaryOnly: redHat, Path: "rpm database"}
				if len(f) >= 3 {
					i.Source, i.SourceVersion = rpmSource(f[2])
				}
				if len(f) == 4 {
					if p := strings.Split(f[3], ":"); len(p) >= 2 {
						i.Stream = p[0] + ":" + p[1]
					}
				}
				out = append(out, i)
			}
		}
		if !redHat {
			resolveRPMSources(out)
		}
		return out, len(out) > 0
	}
	return nil, false
}

// appRoots hold applications outside any web server document root. Only
// lockfiles and the library files WebInventory names are opened, and only
// package names and versions are kept.
var appRoots = []string{"/srv", "/opt"}

var wpVersion = regexp.MustCompile(`\$wp_version\s*=\s*['"]([^'"]+)['"]`)
var jqVersion = regexp.MustCompile(`(?i)jquery(?: javascript library)?[ -]+v?(\d+\.\d+\.\d+)`)

// maxLibraries bounds the libraries one scan keeps in memory. A site user can
// fill a folder with lock files; no real server comes near it.
var maxLibraries = 200000

// WebInventory lists the libraries of the web applications on this machine.
// The second result is false when some could be missing.
func WebInventory(ctx context.Context, s sys.System) ([]Installed, bool) {
	roots := DocRoots(ctx, s)
	docRoots := len(roots)
	for _, r := range appRoots {
		if fi, e := s.Stat(r); e == nil && fi.IsDir {
			roots = append(roots, r)
		}
	}
	if len(roots) == 0 {
		return nil, false
	}
	var out []Installed
	complete := DocRootGap(ctx, s) == "" && len(WebGaps(s)) == 0
	seen := map[string]bool{}
search:
	for n, root := range roots {
		limit := 5000
		if n >= docRoots {
			limit = 50000
		}
		if st, e := s.Stat(root); e == nil && st.Mode&fs.ModeSymlink != 0 {
			complete = false // a linked folder is not followed, so its files are unknown
		}
		w, e := s.Walk(ctx, root, limit)
		if e != nil || !w.Complete || w.Linked {
			complete = false
		}
		in := map[string]bool{}
		for _, fi := range w.Files {
			in[fi.Path] = true
		}
		for _, fi := range w.Files {
			p := fi.Path
			if len(out) > maxLibraries {
				complete = false
				break search
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			// Older Python installers write this form, whose names are not read.
			if strings.Contains(p, "-packages/") && strings.Contains(p, ".egg-info") {
				complete = false
				continue
			}
			// An installed Python package has a folder that carries its name and
			// version. The folder name is all that is used; no file in it is opened.
			if i := strings.Index(p, distInfo+"/"); i >= 0 {
				if dir := p[:i+len(distInfo)]; !seen[dir] {
					seen[dir] = true
					item, ok := distInfoItem(dir)
					complete = complete && ok
					if item.Package != "" {
						out = append(out, item)
					}
				}
				continue
			}
			base := filepath.Base(p)
			if (base == "yarn.lock" || base == "pnpm-lock.yaml") && shippedLock(p, in) {
				continue
			}
			if base != "composer.lock" && base != "package-lock.json" && base != "version.php" && !strings.HasPrefix(base, "jquery") && !extraLockfiles[base] {
				continue
			}
			if base == "version.php" && filepath.Base(filepath.Dir(p)) != "wp-includes" {
				continue
			}
			if strings.HasPrefix(base, "jquery") && !strings.HasSuffix(base, ".js") {
				continue
			}
			r, e := sys.ReadFileNoFollow(ctx, s, p)
			if e != nil || !r.Complete {
				complete = false
				continue
			}
			r.Data = bytes.TrimPrefix(r.Data, []byte("\ufeff"))
			if extraLockfiles[base] {
				items, ok := ParseLockfile(base, p, r.Data)
				complete = complete && ok
				out = append(out, items...)
				continue
			}
			switch base {
			case "composer.lock":
				var x struct {
					Packages    []struct{ Name, Version string }
					PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
				}
				if json.Unmarshal(r.Data, &x) != nil || x.Packages == nil {
					complete = false
					continue
				}
				for _, a := range append(x.Packages, x.PackagesDev...) {
					out = append(out, Installed{Ecosystem: "Packagist", Package: a.Name, Version: strings.TrimPrefix(a.Version, "v"), Path: p})
				}
			case "package-lock.json":
				items, ok := npmLock(r.Data, p)
				complete = complete && ok
				out = append(out, items...)
			case "version.php":
				if m := wpVersion.FindSubmatch(r.Data); m != nil {
					out = append(out, Installed{Ecosystem: "WordPress:Core", Package: "wordpress", Version: string(m[1]), Path: p})
				} else {
					complete = false
				}
			default:
				if m := jqVersion.FindSubmatch(r.Data); m != nil {
					out = append(out, Installed{Ecosystem: "npm", Package: "jquery", Version: string(m[1]), Path: p, Heuristic: true})
				}
			}
		}
	}
	// Where a lock file gives an address or a folder in place of a version, it
	// can hold a password or a user name, and there is nothing to compare.
	n := len(out)
	out = slices.DeleteFunc(out, func(i Installed) bool {
		return !libraryName.MatchString(i.Package) || !libraryVersion.MatchString(i.Version)
	})
	return out, complete && len(out) == n
}

var (
	libraryName    = regexp.MustCompile(`^@?[\w.~-]+(/[\w.~-]+)*$`)
	libraryVersion = regexp.MustCompile(`^[\w.+!~*-]+$`)
)

// shippedLock reports whether a yarn or pnpm lock file came with a package. It
// lists what the author of that package used, not what is installed. in holds
// the files found beside it.
func shippedLock(p string, in map[string]bool) bool {
	if strings.Contains(p, "/node_modules/") {
		return true
	}
	if dir, ok := strings.CutSuffix(p, "/core/yarn.lock"); ok && in[dir+"/core/lib/Drupal.php"] {
		return true
	}
	for i := 0; ; { // below the folder of Composer or of Bundler
		n := strings.Index(p[i:], "/vendor/")
		if n < 0 {
			return false
		}
		end := i + n + len("/vendor/")
		if in[p[:end]+"autoload.php"] || strings.HasPrefix(p[end:], "bundle/") {
			return true
		}
		i = end - 1
	}
}

// npmDependency is one entry of a version 1 package-lock.json.
type npmDependency struct {
	Version      string
	Dependencies map[string]npmDependency
}

// npmLock lists every package of a package-lock.json, nested ones included:
// npm installs a second copy inside the package that needs another version.
// Each name and version is given once.
func npmLock(data []byte, path string) ([]Installed, bool) {
	var x struct {
		LockfileVersion int
		Dependencies    map[string]npmDependency
		Packages        map[string]struct{ Name, Version string }
	}
	if json.Unmarshal(data, &x) != nil || x.LockfileVersion < 1 || x.LockfileVersion > 3 {
		return nil, false
	}
	found := map[[2]string]bool{}
	add := func(name, version string) {
		if strings.HasPrefix(version, "file:") {
			return // a folder of this project, not a published package
		}
		// An alias is written as "npm:real-name@1.2.3".
		if real, ok := strings.CutPrefix(version, "npm:"); ok {
			if i := strings.LastIndex(real, "@"); i > 0 {
				name, version = real[:i], real[i+1:]
			}
		}
		if name != "" && version != "" { // a link to a local folder has no version
			found[[2]string{name, version}] = true
		}
	}
	var walk func(map[string]npmDependency)
	walk = func(deps map[string]npmDependency) {
		for n, d := range deps {
			add(n, d.Version)
			walk(d.Dependencies)
		}
	}
	if len(x.Packages) == 0 { // version 2 repeats its packages here
		walk(x.Dependencies)
	}
	for at, a := range x.Packages {
		const dir = "node_modules/"
		i := strings.LastIndex(at, dir)
		if i < 0 || i > 0 && at[i-1] != '/' {
			continue // the project itself or one of its workspaces
		}
		name := at[i+len(dir):]
		if a.Name != "" { // given when the folder name is an alias
			name = a.Name
		}
		add(name, a.Version)
	}
	return npmItems(found, path), true
}
