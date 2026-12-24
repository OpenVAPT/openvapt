package host

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
	"github.com/openvapt/openvapt/internal/vulndb"
)

var cveRefs = []check.Ref{{Title: "OSV vulnerability database", URL: "https://osv.dev/"}, {Title: "NVD", URL: "https://nvd.nist.gov/"}, {Title: "CISA KEV", URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}}
var cveStandards = check.Standards{CWE: []string{"CWE-1104"}, OWASP: []string{"A03:2025"}, NIST: []string{"SI-2", "RA-5"}}

// repeatsKnownFlaw records the advisory's CVEs for the group and reports
// whether every one of them was already seen.
func repeatsKnownFlaw(group string, a vulndb.Advisory, seen map[string]bool) bool {
	cves := vulndb.CVEs(a)
	all := len(cves) > 0
	for _, c := range cves {
		key := group + "\x00" + c
		if !seen[key] {
			all = false
			seen[key] = true
		}
	}
	return all
}

// onceGroup is the group within which one advisory is reported once. A SUSE
// inventory has no source names to group by, so there each advisory is reported
// once for the host, under the first installed package it names, even when an
// earlier advisory named the same CVE: it can name other packages.
func onceGroup(p collect.Installed, group string) string {
	if p.BinaryOnly && p.Source == "" {
		return ""
	}
	return group
}

// minorResults gives one line per source package, because a long-lived server
// can match hundreds of lesser advisories and each one alone rarely needs action.
func minorResults(items []collect.Installed, db vulndb.Snapshot, keep func(vulndb.Advisory) bool, label string) []check.Result {
	type tally struct {
		ids     []string
		version string
		matcher string
		unrated bool
		pro     int
		notes   []string
	}
	byName := map[string]*tally{}
	seen := map[string]bool{}
	items, newer := newestFirst(items)
	for i, p := range items {
		group := p.Source
		if group == "" {
			group = p.Package
		}
		if p.Layer != "" {
			group = "layer " + p.Layer + ": " + group
		}
		once := onceGroup(p, group)
		if newer[i] != "" {
			group += " (older version)"
		}
		for _, nv := range p.Names() {
			for _, m := range db.MatchStream(p.Ecosystem, nv[0], nv[1], p.Stream) {
				a := m.Advisory
				if !keep(a) {
					continue
				}
				if key := once + "\x00id\x00" + a.ID; seen[key] {
					continue
				} else {
					seen[key] = true
				}
				if once != "" && repeatsKnownFlaw(group, a, seen) {
					continue
				}
				t := byName[group]
				if t == nil {
					t = &tally{version: nv[1], matcher: p.Matcher(m.Matcher)}
					byName[group] = t
				}
				t.ids = append(t.ids, a.ID)
				t.unrated = t.unrated || a.Severity == vulndb.Unrated
				if _, pro := vulndb.FixedVersion(a, p.Ecosystem, nv[0], nv[1], p.Stream); pro {
					t.pro++
				}
				t.notes = collect.CoverageNotes(p.Ecosystem)
				if newer[i] != "" {
					t.notes = append([]string{keptOlder(p.Package, p.Version, newer[i])}, t.notes...)
				}
			}
		}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]check.Result, 0, len(names))
	for _, n := range names {
		t := byName[n]
		sort.Strings(t.ids)
		shown := t.ids
		if len(shown) > 5 {
			shown = shown[:5]
		}
		kind := label
		if t.unrated {
			kind = "Medium, Low or unrated"
		}
		if t.pro > 0 {
			t.notes = append([]string{fmt.Sprintf("Ubuntu fixes %d of them only through its Ubuntu Pro subscription.", t.pro)}, t.notes...)
		}
		out = append(out, check.FailR(n, fmt.Sprintf("%s %s: %d %s advisories, including %s", n, t.version, len(t.ids), kind, strings.Join(shown, ", ")), append(append([]string{"matcher: " + t.matcher}, t.notes...), db.Notice())...))
	}
	return out
}

// newestFirst puts the newest version of a package that is installed in several
// versions before the others, and names it for each older item. Package managers
// keep the previous kernel on purpose, so its flaws are told apart from those of
// the current one.
func newestFirst(items []collect.Installed) (sorted []collect.Installed, newer map[int]string) {
	key := func(p collect.Installed) string {
		name := p.Package
		if m := debKernel.FindStringSubmatch(name); m != nil {
			name = m[1] + " " + p.Source // the kernel version is a part of the name
		}
		return p.Layer + "\x00" + p.Ecosystem + "\x00" + name
	}
	newest := map[string]string{}
	for _, p := range items {
		if v, ok := newest[key(p)]; !ok || vulndb.Newer(p.Ecosystem, p.Version, v) {
			newest[key(p)] = p.Version
		}
	}
	older := func(p collect.Installed) bool { return vulndb.Newer(p.Ecosystem, newest[key(p)], p.Version) }
	sorted = slices.Clone(items)
	sort.SliceStable(sorted, func(i, j int) bool { return !older(sorted[i]) && older(sorted[j]) })
	newer = map[int]string{}
	for i, p := range sorted {
		if older(p) {
			newer[i] = newest[key(p)]
		}
	}
	return sorted, newer
}

// idleKernels leaves out the older kernels a package manager keeps for a
// restart, when the running kernel is the newest one installed: their flaws are
// not in use. The note names them. When that is not certain, nothing is left out,
// and a Debian or Ubuntu kernel of another series (source package) stays judged.
func idleKernels(ctx context.Context, s sys.System, items []collect.Installed) ([]collect.Installed, string) {
	out, err := s.Run(ctx, "uname", "-r")
	running := strings.TrimSpace(out)
	if err != nil || running == "" {
		return items, ""
	}
	for _, suffix := range []string{".x86_64", ".aarch64", ".ppc64le", ".s390x", "-default"} { // of RPM kernels
		running = strings.TrimSuffix(running, suffix)
	}
	// The package of the running kernel must be there, and no newer one of it.
	sorted, newer := newestFirst(items)
	found, series := false, ""
	for i, p := range sorted {
		m := kernelRelease.FindStringSubmatch(p.Package)
		if m == nil {
			continue
		}
		release := m[1]
		if release == "" { // the RPM version, without its epoch
			release = p.Version[strings.Index(p.Version, ":")+1:]
		}
		// SUSE adds a rebuild number to the package that uname does not show.
		if release != running && !strings.HasPrefix(release, running+".") {
			continue
		}
		if newer[i] != "" {
			return items, ""
		}
		found, series = true, p.Source
	}
	if !found {
		return items, ""
	}
	var rest []collect.Installed
	var idle []string
	for i, p := range sorted {
		if newer[i] == "" || !rpmKernel.MatchString(p.Package) && (!debKernel.MatchString(p.Package) || p.Source != series) {
			rest = append(rest, p)
		} else if kernelRelease.MatchString(p.Package) {
			idle = append(idle, p.Package+" "+p.Version)
		}
	}
	if len(idle) == 0 {
		return rest, ""
	}
	return rest, "Not judged, because the kernel that is running replaced them and no newer version of its package is installed: " + shortList(idle, 3) + ". Remove an older kernel once the current one has proved itself, because a restart into it would bring its flaws back."
}

// kernelRelease matches the package that holds a kernel, with its release when
// the name carries it. rpmKernel matches the packages of an RPM kernel that are
// installed in several versions; debKernel does so for Debian and Ubuntu.
var (
	kernelRelease = regexp.MustCompile(`^(?:linux-image-(?:unsigned-)?(\d.*)|kernel(?:-core|-default)?)$`)
	rpmKernel     = regexp.MustCompile(`^kernel(?:-(?:core|modules|modules-core|modules-extra|devel|default|default-devel|default-base))?$`)
)

// debKernel matches a package whose name holds its kernel version, such as
// linux-image-6.8.0-51-generic or linux-hwe-6.8-headers-6.8.0-51.
var debKernel = regexp.MustCompile(`^(linux-.+?)-\d+\.\d+\.\d+[-+]`)

// keptOlder explains an older version that is installed beside a newer one.
func keptOlder(name, version, newer string) string {
	return "The newer version " + newer + " of " + name + " is installed as well. Restart if the server still runs " + version + ", then remove the older version."
}

// dataEnded says why the advisories of a release give no full answer any more.
// An Alpine branch still gets a stray record after its support ended, and an
// Ubuntu release keeps getting records for some packages and none for others, so
// there the support date decides as well.
func dataEnded(h vulndb.Header, ecosystem string) string {
	if why := h.ReleaseEnded(ecosystem); why != "" {
		return why
	}
	name, release, _ := strings.Cut(ecosystem, ":")
	release = strings.TrimSuffix(strings.TrimPrefix(release, "v"), ":LTS")
	if name != "Alpine" && name != "Ubuntu" {
		return ""
	}
	if end := eol[strings.ToLower(name)+" "+release]; end != "" && end < h.Generated { // both are written year first
		return "Standard support for " + name + " " + release + " ended on " + end + ", so its advisories are no longer complete"
	}
	return ""
}

// fixedFirst puts advisories with a published fix before those without, so
// that a flaw which one record calls unfixed and a notice of the same release
// fixes is reported with its fix.
func fixedFirst(ms []vulndb.Match, fixed func(vulndb.Advisory) string) []vulndb.Match {
	sort.SliceStable(ms, func(i, j int) bool { return fixed(ms[i].Advisory) != "" && fixed(ms[j].Advisory) == "" })
	return ms
}

// listed is how many advisories of one package HOST-CVE-001 reports one by one.
const listed = 25

// condense keeps a long result readable: an old kernel can match thousands of
// advisories. Advisories without a published fix become one line for each
// package, because no update can clear them yet, and so do those of a package
// past the first listed, most severe first. The counts always add up to every
// match.
func condense(found []advisoryFinding, notice string, notes []string) []check.Result {
	var names []string
	fixable := map[string][]advisoryFinding{}
	var waiting, pro, older = map[string][]advisoryFinding{}, map[string][]advisoryFinding{}, map[string][]advisoryFinding{}
	for _, f := range found {
		if !slices.Contains(names, f.name) {
			names = append(names, f.name)
		}
		to := fixable
		switch {
		case f.newer != "":
			to = older
		case f.pro:
			to = pro
		case !f.fixed:
			to = waiting
		}
		to[f.name] = append(to[f.name], f)
	}
	sum := func(object, text string, fs []advisoryFinding) check.Result {
		var ids []string
		for _, f := range fs[:min(5, len(fs))] {
			ids = append(ids, f.id)
		}
		word := "advisories"
		if len(fs) == 1 {
			word = "advisory"
		}
		r := check.FailR(object, fmt.Sprintf("%s %s: %d %s High or Critical %s, including %s", fs[0].name, fs[0].version, len(fs), text, word, strings.Join(ids, ", ")), append(slices.Clone(notes), notice)...)
		for _, f := range fs {
			r.Further = append(r.Further, f.id)
		}
		return r
	}
	var out []check.Result
	for _, n := range names {
		for _, fs := range [][]advisoryFinding{fixable[n], waiting[n], pro[n], older[n]} {
			sort.SliceStable(fs, func(i, j int) bool { return fs[i].critical && !fs[j].critical })
		}
		fs := fixable[n]
		for _, f := range fs[:min(listed, len(fs))] {
			out = append(out, f.result)
		}
		if len(fs) > listed {
			out = append(out, sum(n+" (further advisories)", "further", fs[listed:]))
		}
		if w := older[n]; len(w) > 0 {
			r := sum(n+" (older version)", "further", w)
			r.Evidence = append([]string{keptOlder(n, w[0].version, w[0].newer)}, r.Evidence...)
			out = append(out, r)
		}
		if w := pro[n]; len(w) > 0 {
			r := sum(n+" (fix only in Ubuntu Pro)", "Pro-only", w)
			last := w[0].fix
			for _, f := range w {
				if vulndb.Newer("Ubuntu:", f.fix, last) {
					last = f.fix
				}
			}
			r.Evidence = append([]string{"Ubuntu publishes the fix for this release only through its Ubuntu Pro subscription; version " + last + " has all of them. Without it, no normal update clears this: remove the package if it is not needed, or move to a release that has the fix."}, r.Evidence...)
			out = append(out, r)
		}
		if w := waiting[n]; len(w) > 0 {
			r := sum(n+" (no fix published)", "unfixed", w)
			r.Evidence = append([]string{"The snapshot names no fixed version for this release. Watch for an update, or remove the package if it is not needed. A package the publisher no longer supports gets no fix: move to a supported one."}, r.Evidence...)
			out = append(out, r)
		}
	}
	return out
}

// advisoryFinding is one match of HOST-CVE-001 before condense.
type advisoryFinding struct {
	name, version, id string
	critical, fixed   bool
	pro               bool   // only Ubuntu Pro has the fix
	fix               string // the fixed version, if any
	newer             string // the newer version installed beside this one
	result            check.Result
}

func init() {
	for _, spec := range []struct {
		id, title string
		sev       check.Severity
		kev, age  bool
		cvss      string
		minor     bool
	}{
		// Representative vectors: a vulnerable package usually needs a reachable
		// code path (AC:H); a known exploited one is used in the wild (AC:L);
		// an outdated snapshot only hides information.
		{"HOST-CVE-001", "Installed OS Packages With Known Vulnerabilities", check.High, false, false, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", false},
		{"HOST-CVE-002", "Known Exploited Vulnerabilities Present", check.Critical, true, false, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", false},
		{"HOST-CVE-003", "Vulnerability Snapshot Outdated or Test Data", check.Low, false, true, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", false},
		{"HOST-CVE-004", "Installed OS Packages With Medium or Low Advisories", check.Low, false, false, "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N", true},
	} {
		x := spec
		check.Register(&check.Check{
			ID:        x.id,
			Title:     x.title,
			Domain:    check.DomainHost,
			Severity:  x.sev,
			Category:  check.CatPatch,
			Effort:    check.EffortMedium,
			CVSS:      x.cvss,
			Summary:   "Checks installed packages against an offline vulnerability snapshot. HOST-CVE-001 lists High and Critical advisories, HOST-CVE-002 known exploited ones, and HOST-CVE-004 sums up Medium, Low and unrated advisories per package.",
			Rationale: "Known vulnerable package versions can expose a server to documented attacks.",
			Detection: "Reads installed package versions and matches OSV ecosystem ranges; each match names its matcher (exact version or range) and the snapshot date. HOST-CVE-001 lists up to 25 advisories with a published fix for each package, Critical ones first, and gives the number of the others. Advisories without a published fix are one line for each package, and so are those that Ubuntu fixes only through Ubuntu Pro and those that only an older version kept beside a newer one has. An older kernel is noted but not judged when uname -r shows that the running kernel replaced it and no newer version of that package is installed. Red Hat Enterprise Linux hosts are compared with the errata of the main release only, so a host on an extended support subscription can show a fix it already holds under another version, and other Red Hat products are not compared. SUSE Linux Enterprise, SUSE Linux Micro and openSUSE Leap hosts are compared with every module of their release; SUSE publishes no rating in this feed, so severity is the highest that other publishers in the snapshot give the same CVE, and an advisory nobody rates is counted by HOST-CVE-004. Known exploited findings show the dates and the ransomware flag of the CISA catalogue; its due date applies to US federal agencies. A release the snapshot does not cover, such as CentOS Stream or openSUSE Tumbleweed, is reported Incomplete, and so is a release whose advisories have ended, because flaws found later are not in the data. When the binary carries only the test fixture snapshot (a source build without 'make vulndb'), the check reports Incomplete rather than Pass, because no advisory data was available.",
			Fix:       "Install the vendor security update, and restart the server after a kernel update. No update clears an advisory without a published fix: remove the package if it is not needed, or move to a supported release. For a source build, run 'make vulndb' to embed a snapshot generated from OSV and CISA KEV, then rebuild.",
			Verify:    "Re-run OpenVAPT after patching and confirm the finding is absent.",
			Refs:      cveRefs,
			Standards: cveStandards,
			Run: func(ctx context.Context, s sys.System) []check.Result {
				if !x.age {
					sys.Plan(s, "run", "uname -r", "the installed packages could be listed")
				}
				db, e := collect.VulnDB(ctx, s, collect.Ecosystem(collect.OSRelease(s)))
				if e != nil {
					return []check.Result{check.IncompleteR("vulnerability snapshot", "Snapshot could not be read")}
				}
				if db.Header.Fixture {
					return []check.Result{check.IncompleteR("vulnerability snapshot", "No advisory data: the embedded snapshot is test fixture data", collect.FixtureNotice, db.Notice())}
				}
				if x.age {
					if old, _ := db.Age(time.Now()); old {
						return []check.Result{check.FailR("vulnerability snapshot", db.Notice())}
					}
					return []check.Result{check.PassR("vulnerability snapshot", db.Notice())}
				}
				items, ok := collect.HostInventory(ctx, s)
				if gap := collect.ReleaseGap(collect.OSRelease(s)); !ok && gap != "" {
					return []check.Result{check.IncompleteR("OS package inventory", gap, db.Notice())}
				}
				if !ok {
					return []check.Result{check.IncompleteR("OS package inventory", "Installed packages could not be fully inventoried", db.Notice())}
				}
				if len(items) > 0 && !db.Covers(items[0].Ecosystem) {
					return []check.Result{check.IncompleteR("OS package inventory", "The snapshot has no advisories for "+items[0].Ecosystem, db.Notice())}
				}
				var notes []string
				if len(items) > 0 {
					notes = collect.CoverageNotes(items[0].Ecosystem)
				}
				items, idle := idleKernels(ctx, s, items)
				if idle != "" {
					notes = append(slices.Clone(notes), idle)
				}
				clean := append(slices.Clone(notes), db.Notice())
				// Versions the comparator cannot order exactly were compared by
				// approximation: no match for them is not a clean result.
				var approx []check.Result
				if un := collect.VersionsNotUnderstood(items); len(un) > 0 {
					msg, ev := collect.ApproximateNote(un)
					approx = []check.Result{check.IncompleteR("OS package inventory", msg, append(ev, db.Notice())...)}
				}
				if len(items) > 0 {
					if ended := dataEnded(db.Header, items[0].Ecosystem); ended != "" {
						approx = append(approx, check.IncompleteR("advisory data", ended, "Move to a release that the publisher still supports.", db.Notice()))
					}
				}
				if x.minor {
					out := append(minorResults(items, db, func(a vulndb.Advisory) bool {
						return a.Severity == "medium" || a.Severity == "low" || a.Severity == vulndb.Unrated
					}, "Medium or Low"), approx...)
					if len(out) == 0 {
						return []check.Result{check.PassR("OS package inventory", "No Medium or Low advisories match the embedded snapshot", clean...)}
					}
					return out
				}
				var out []check.Result
				var found []advisoryFinding  // one for each of out
				seen := map[string]int{}     // binaries of one source share one advisory; its place in out, or -1
				seenCVE := map[string]bool{} // and sources repeat one flaw under several ids
				items, newer := newestFirst(items)
				for i, p := range items {
					group := p.Source
					if group == "" {
						group = p.Package
					}
					for _, nv := range p.Names() {
						name, version := nv[0], nv[1]
						fix := func(a vulndb.Advisory) string {
							v, _ := vulndb.FixedVersion(a, p.Ecosystem, name, version, p.Stream)
							return v
						}
						for _, m := range fixedFirst(db.MatchStream(p.Ecosystem, name, version, p.Stream), fix) {
							a := m.Advisory
							if x.kev && !a.KEV {
								continue
							}
							if !x.kev && a.Severity != "high" && a.Severity != "critical" {
								continue
							}
							once := onceGroup(p, group)
							key := once + "\x00" + a.ID
							if at, ok := seen[key]; ok {
								if at >= 0 && once == "" {
									switch n := len(out[at].Evidence); {
									case n < 20:
										out[at].Evidence = append(out[at].Evidence, "also installed: "+p.Package+" "+version)
									case n == 20:
										out[at].Evidence = append(out[at].Evidence, "and further packages of the same advisory")
									}
								}
								continue
							}
							seen[key] = -1
							if once != "" && repeatsKnownFlaw(group, a, seenCVE) {
								continue
							}
							seen[key] = len(out)
							fixed, pro := vulndb.FixedVersion(a, p.Ecosystem, name, version, p.Stream)
							f := advisoryFinding{name: name, version: version, id: a.ID, critical: a.Severity == "critical", fixed: fixed != "", pro: pro, fix: fixed, newer: newer[i]}
							known := f.fixed
							if pro {
								fixed += " (Ubuntu Pro)"
							}
							if !known {
								fixed = "no version published yet"
							}
							ev := []string{"matcher: " + p.Matcher(m.Matcher), "installed package: " + p.Package}
							if x.kev {
								ev = append(ev, a.ExploitNotes()...)
							}
							if f.newer != "" {
								ev = append(ev, keptOlder(p.Package, p.Version, f.newer))
							}
							ev = append(append(ev, notes...), db.Notice())
							out = append(out, check.FailR(name, fmt.Sprintf("%s %s: %s (%s), fixed in %s, severity %s", name, version, a.ID, strings.Join(a.Aliases, ", "), fixed, a.Severity), ev...).About(a.ID, a.Aliases))
							found = append(found, f)
						}
					}
				}
				if !x.kev {
					for i := range out { // evidence was still being added until here
						found[i].result = out[i]
					}
					out = condense(found, db.Notice(), notes)
				}
				out = append(out, approx...)
				if len(out) == 0 {
					return []check.Result{check.PassR("OS package inventory", "No matching advisories in the embedded snapshot", clean...)}
				}
				return out
			},
		})
	}
}

func init() {
	check.Register(&check.Check{
		ID: "HOST-CVE-005", Title: "Container Image Layers With Known Vulnerabilities", Domain: check.DomainHost,
		Severity: check.Medium, Category: check.CatPatch, Effort: check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
		Summary:   "Checks package lists inside local Docker image layers against the offline vulnerability snapshot.",
		Rationale: "A patched host can still run containers built from old images, because host updates never reach them.",
		Detection: "Reads the dpkg and apk package databases inside Docker overlay2 layers, refusing a final symbolic link, and matches High, Critical and known exploited advisories. It reads layers, not running containers, and rpm image layers are not covered. A later layer may hold a newer version, so each finding is labelled heuristic. It reports Incomplete when a layer cannot be read or its distribution cannot be told.",
		Fix:       "Rebuild each image from an updated base image, redeploy it and remove the old image.",
		Verify:    "Re-run this check after removing the old images and confirm the layer is no longer listed.",
		Refs:      cveRefs,
		Standards: cveStandards,
		Run: func(ctx context.Context, s sys.System) []check.Result {
			items, found, complete := collect.LayerInventory(ctx, s)
			var releases []string
			for _, p := range items {
				if !slices.Contains(releases, p.Ecosystem) {
					releases = append(releases, p.Ecosystem)
				}
			}
			if len(releases) == 0 {
				releases = []string{""} // the header is still needed
			}
			var out []check.Result
			var covered []collect.Installed
			var db vulndb.Snapshot
			for _, eco := range releases { // one release in memory at a time
				db = vulndb.Snapshot{}
				var e error
				if db, e = collect.ReleaseDB(s, eco); e != nil {
					return []check.Result{check.IncompleteR("vulnerability snapshot", "Snapshot could not be read")}
				}
				if db.Header.Fixture {
					return []check.Result{check.IncompleteR("vulnerability snapshot", "No advisory data: the embedded snapshot is test fixture data", collect.FixtureNotice, db.Notice())}
				}
				if !found {
					return []check.Result{check.SkipR("image layers", "No Docker image layer with a package database was found")}
				}
				if !db.Covers(eco) {
					complete = complete && len(items) == 0
					continue
				}
				var here []collect.Installed
				for _, p := range items {
					if p.Ecosystem == eco {
						here = append(here, p)
					}
				}
				covered = append(covered, here...)
				out = append(out, minorResults(here, db, func(a vulndb.Advisory) bool {
					return a.KEV || a.Severity == "high" || a.Severity == "critical"
				}, "High, Critical or known exploited")...)
				if ended := dataEnded(db.Header, eco); ended != "" {
					out = append(out, check.IncompleteR("advisory data for "+eco, ended, "Rebuild the image from a release that the publisher still supports.", db.Notice()))
				}
			}
			sort.SliceStable(out, func(i, j int) bool { return out[i].Target < out[j].Target })
			if un := collect.VersionsNotUnderstood(covered); len(un) > 0 {
				msg, ev := collect.ApproximateNote(un)
				out = append(out, check.IncompleteR("image layer package versions", msg, append(ev, db.Notice())...))
			}
			if !complete {
				out = append(out, check.IncompleteR("image layers", "Some image layers could not be read, placed in a distribution or matched to snapshot data", db.Notice()))
			}
			if len(out) == 0 {
				return []check.Result{check.PassR("image layers", "No matching advisories in the embedded snapshot", db.Notice())}
			}
			return out
		},
	})
}
