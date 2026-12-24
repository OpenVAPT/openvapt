package web

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

func init() {
	check.Register(&check.Check{
		ID:        "WEB-CVE-001",
		Title:     "Vulnerable Web Application Libraries",
		Domain:    check.DomainWeb,
		Severity:  check.High,
		Category:  check.CatPatch,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Matches local web library versions against offline OSV advisories; WordPress core is inventoried and reported Incomplete because OSV publishes no WordPress feed.",
		Rationale: "Unpatched web libraries can expose users and server data to known vulnerabilities.",
		Detection: "Reads lockfiles (Packagist composer.lock; npm package-lock.json, yarn.lock and pnpm-lock.yaml; PyPI poetry.lock, uv.lock, Pipfile.lock and exact pins in requirements.txt; RubyGems Gemfile.lock; Go go.mod; and crates.io Cargo.lock; only package names and versions are kept), the names of the *.dist-info folders of installed Python packages (no file in them is opened), wp-includes/version.php (inventoried as WordPress:Core; OSV publishes no WordPress export, so a real snapshot has no data for it) and jQuery file headers under configured document roots, /srv and /opt, and matches them against the snapshot. A project's own folders (workspace, link and editable entries) are not published packages and are left out, as are yarn.lock and pnpm-lock.yaml files inside node_modules, Composer or Bundler vendor folders and Drupal core, which list what the author of a package used. Libraries in other places, such as home folders and /usr/local, are not looked for. pnpm lockfile versions 5, 6 and 9 and uv lockfile version 1 are understood; a lockfile in another version or form, an entry with an address in place of a version, and a Python package installed in the older egg-info form make the result Incomplete. Medium and Low advisories are listed without failing the check. Each match names its matcher: exact version, range, or heuristic for a version read from a file header. A match in the CISA Known Exploited Vulnerabilities catalogue shows its dates and ransomware flag; the due date applies to US federal agencies. Inventory the snapshot has no advisory data for (for example WordPress core, for which OSV publishes no feed, or the test fixture snapshot of a source build) is reported Incomplete, never Pass.",
		Fix:       "Update the affected library or WordPress core and deploy a refreshed lockfile or asset. For a source build, run 'make vulndb' to embed a generated snapshot.",
		Verify:    "Re-run OpenVAPT and verify that the vulnerable version is no longer deployed.",
		Refs:      []check.Ref{{Title: "OSV", URL: "https://osv.dev/"}, {Title: "OSV schema, defined ecosystems (WordPress)", URL: "https://ossf.github.io/osv-schema/"}, {Title: "NVD", URL: "https://nvd.nist.gov/"}, {Title: "Python Packaging User Guide, Recording Installed Projects", URL: "https://packaging.python.org/en/latest/specifications/recording-installed-packages/"}, {Title: "pnpm, Specifications of the Lockfile (GitHub)", URL: "https://github.com/pnpm/spec/tree/master/lockfile"}},
		Standards: check.Standards{CWE: []string{"CWE-1104"}, OWASP: []string{"A03:2025"}, NIST: []string{"SI-2", "RA-5"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			db, e := collect.VulnDB(ctx, s)
			if e != nil {
				return []check.Result{check.IncompleteR("web inventory", "Snapshot could not be read")}
			}
			if db.Header.Fixture {
				return []check.Result{check.IncompleteR("web inventory", "No advisory data: the embedded snapshot is test fixture data", collect.FixtureNotice, db.Notice())}
			}
			items, ok := collect.WebInventory(ctx, s)
			if !ok && len(items) == 0 {
				return []check.Result{check.IncompleteR("web inventory", "Web libraries could not be fully inventoried", db.Notice())}
			}
			if len(items) == 0 {
				return []check.Result{check.SkipR("web inventory", "No web libraries or lockfiles were found")}
			}
			var out []check.Result
			uncovered := map[string]bool{}
			var matched []collect.Installed
			lesser := map[string][]string{} // Medium and Low advisories, which do not fail this check
			for _, p := range items {
				eco := strings.SplitN(p.Ecosystem, ":", 2)[0]
				if !db.HasEcosystem(eco) {
					uncovered[eco] = true
					continue
				}
				matched = append(matched, p)
				for _, m := range db.Match(p.Ecosystem, p.Package, p.Version) {
					a := m.Advisory
					if !a.KEV && (a.Severity == "medium" || a.Severity == "low") {
						if n := p.Package + " " + p.Version; !slices.Contains(lesser[n], a.ID) {
							lesser[n] = append(lesser[n], a.ID)
						}
						continue
					}
					ev := append([]string{"matcher: " + p.Matcher(m.Matcher), "source: " + p.Path}, a.ExploitNotes()...)
					out = append(out, check.FailR(p.Package, fmt.Sprintf("%s %s: %s (%s), severity %s", p.Package, p.Version, a.ID, strings.Join(a.Aliases, ", "), a.Severity), append(ev, db.Notice())...).About(a.ID, a.Aliases))
				}
			}
			for eco := range uncovered {
				out = append(out, check.IncompleteR(eco+" inventory", "No "+eco+" advisory data in snapshot; "+eco+" components were inventoried but could not be matched", db.Notice()))
			}
			if un := collect.VersionsNotUnderstood(matched); len(un) > 0 {
				msg, ev := collect.ApproximateNote(un)
				out = append(out, check.IncompleteR("web library versions", msg, append(ev, db.Notice())...))
			}
			if !ok { // one big or unreadable folder must not hide what was found elsewhere
				out = append(out, check.IncompleteR("web inventory", "Web libraries could not be fully inventoried", db.Notice()))
			}
			if len(lesser) > 0 {
				var ev []string
				for _, n := range slices.Sorted(maps.Keys(lesser)) {
					if len(ev) == 20 {
						ev = append(ev, fmt.Sprintf("and %d further packages", len(lesser)-20))
						break
					}
					ids := lesser[n]
					ev = append(ev, fmt.Sprintf("%s: %d, including %s", n, len(ids), strings.Join(ids[:min(5, len(ids))], ", ")))
				}
				out = append(out, check.PassR("Medium and Low advisories", fmt.Sprintf("Medium or Low advisories match %d library versions and do not fail this check", len(lesser)), append(ev, db.Notice())...))
			}
			if len(out) == 0 {
				return []check.Result{check.PassR("web inventory", "No matching advisories in the embedded snapshot", db.Notice())}
			}
			return out
		},
	})
}
