package lab

import (
	"encoding/json"
	"time"

	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
	"github.com/openvapt/openvapt/internal/vulndb"
)

// labSnapshot is the advisory data the simulated servers are matched
// against. It is illustrative test data (the ranges are plausible, not
// authoritative) and is carried inside the lab, so the lab behaves the same
// whether the binary embeds the tiny fixture or a generated release
// snapshot. generated sets the snapshot date: an old date makes HOST-CVE-003
// fail on the vulnerable server.
func labSnapshot(generated string) string {
	adv := func(id, cve, sev string, kev bool, eco, pkg, fixed string) vulndb.Advisory {
		return vulndb.Advisory{ID: id, Aliases: []string{cve}, Summary: cve + " (lab test data, illustrative range)", Severity: sev, KEV: kev,
			References: []string{"https://nvd.nist.gov/vuln/detail/" + cve},
			Affected:   []vulndb.Affected{{Ecosystem: eco, Package: pkg, Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}}
	}
	s := vulndb.Snapshot{Header: vulndb.Header{Schema: 1, Generated: generated, Fixture: false,
		Sources: []vulndb.Source{{Name: "OpenVAPT simulated lab", URL: "https://openvapt.com/learn.html", Licence: "lab test data"}}},
		Advisories: []vulndb.Advisory{
			adv("LAB-CVE-2021-3156", "CVE-2021-3156", "high", true, "Ubuntu:18.04:LTS", "sudo", "1.8.21p2-3ubuntu1.5"),
			adv("LAB-CVE-2021-3518", "CVE-2021-3518", "medium", false, "Ubuntu:18.04:LTS", "sudo", "1.8.21p2-3ubuntu1.5"),
			adv("LAB-CVE-2024-6387", "CVE-2024-6387", "high", false, "Ubuntu:24.04:LTS", "lab-not-installed", "1"), // the hardened lab's release has data
			adv("LAB-CVE-2021-4034", "CVE-2021-4034", "high", true, "Ubuntu:18.04:LTS", "policykit-1", "0.105-20ubuntu0.18.04.6"),
			adv("LAB-CVE-2020-11022", "CVE-2020-11022", "high", false, "npm", "jquery", "3.5.0"),
			adv("LAB-CVE-2020-11022", "CVE-2020-11022", "high", false, "Packagist", "components/jquery", "3.5.0"),
			adv("LAB-CVE-2019-17671", "CVE-2019-17671", "high", false, "WordPress:Core", "wordpress", "5.2.4"),
			adv("LAB-CVE-2023-30861", "CVE-2023-30861", "high", false, "PyPI", "flask", "2.2.5"),
			adv("LAB-CVE-2022-30123", "CVE-2022-30123", "critical", false, "RubyGems", "rack", "2.2.3.1"),
		}}
	s.Header.Counts = vulndb.Counts{Advisories: len(s.Advisories), Affected: len(s.Advisories)}
	b, _ := json.Marshal(s)
	return string(b)
}

func init() {
	Register(func(f *sys.Fake) {
		f.Files["/var/lib/dpkg/status"] += "\n\nPackage: sudo\nStatus: install ok installed\nVersion: 1.8.21p2-3ubuntu1.4\n\nPackage: openssh-server\nStatus: install ok installed\nVersion: 1:7.6p1-4ubuntu0.6\n\nPackage: policykit-1\nStatus: install ok installed\nVersion: 0.105-20ubuntu0.18.04.5\n"
		f.Files["/etc/apache2/sites-enabled/shop.conf"] += "DocumentRoot /var/www/shop\n"
		f.Files["/var/www/shop/package-lock.json"] = "{\"lockfileVersion\":2,\"packages\":{\"node_modules/jquery\":{\"version\":\"3.4.1\"}}}"
		f.Infos["/var/www/shop/package-lock.json"] = sys.FileInfo{Path: "/var/www/shop/package-lock.json", Mode: 0o644, ModTime: time.Now().Add(-800 * 24 * time.Hour)}
		// WordPress 5.2.1 core, read from wp-includes/version.php.
		f.Files["/var/www/shop/wp-includes/version.php"] = "<?php\n$wp_version = '5.2.1';\n$wp_db_version = 44719;\n"
		f.Files["/var/www/shop/api/requirements.txt"] = "Flask==2.0.1\n"
		f.Files["/var/www/shop/admin/Gemfile.lock"] = "GEM\n  specs:\n    rack (2.2.3)\n\n"
		lockInfo(f, 800, "/var/www/shop/api/requirements.txt", "/var/www/shop/admin/Gemfile.lock")
		moreLibraries(f, 800, "3.4.1", "2.0.1")
		f.Infos["/var/www/shop/wp-includes/version.php"] = sys.FileInfo{Path: "/var/www/shop/wp-includes/version.php"}
		f.Files[collect.LabSnapshotPath] = labSnapshot("2021-01-01")
	}, func(f *sys.Fake) {
		f.Files["/var/lib/dpkg/status"] += "\n\nPackage: sudo\nStatus: install ok installed\nVersion: 1.9.15p5-3ubuntu5\n\nPackage: openssh-server\nStatus: install ok installed\nVersion: 1:9.6p1-3ubuntu13\n\nPackage: policykit-1\nStatus: install ok installed\nVersion: 124-2ubuntu1\n"
		f.Files["/etc/apache2/sites-enabled/shop.conf"] += "DocumentRoot /var/www/shop\n"
		f.Files["/var/www/shop/package-lock.json"] = "{\"lockfileVersion\":3,\"packages\":{\"node_modules/jquery\":{\"version\":\"3.7.1\"}}}"
		f.Infos["/var/www/shop/package-lock.json"] = sys.FileInfo{Path: "/var/www/shop/package-lock.json", Mode: 0o644, ModTime: time.Now().Add(-30 * 24 * time.Hour)}
		f.Files["/var/www/shop/wp-includes/version.php"] = "<?php\n$wp_version = '6.7.1';\n"
		f.Files["/var/www/shop/api/requirements.txt"] = "Flask==3.0.3\n"
		f.Files["/var/www/shop/admin/Gemfile.lock"] = "GEM\n  specs:\n    rack (3.1.8)\n\n"
		lockInfo(f, 20, "/var/www/shop/api/requirements.txt", "/var/www/shop/admin/Gemfile.lock")
		moreLibraries(f, 20, "3.7.1", "3.0.3")
		f.Infos["/var/www/shop/wp-includes/version.php"] = sys.FileInfo{Path: "/var/www/shop/wp-includes/version.php"}
		f.Files[collect.LabSnapshotPath] = labSnapshot(time.Now().UTC().Format("2006-01-02"))
	})
}

// moreLibraries adds the other library lists WEB-CVE-001 reads: lock files of
// Yarn, pnpm and uv, and the folder of an installed Python package.
func moreLibraries(f *sys.Fake, days int, jquery, flask string) {
	const shop = "/var/www/shop"
	f.Files[shop+"/theme/yarn.lock"] = "# yarn lockfile v1\n\n\njquery@^3.0.0:\n  version \"" + jquery + "\"\n"
	f.Files[shop+"/widgets/pnpm-lock.yaml"] = "lockfileVersion: '9.0'\n\npackages:\n\n  jquery@" + jquery + ":\n    resolution: {integrity: sha512-lab}\n"
	f.Files[shop+"/jobs/uv.lock"] = "version = 1\n\n[[package]]\nname = \"flask\"\nversion = \"" + flask + "\"\nsource = { registry = \"https://pypi.org/simple\" }\n"
	lockInfo(f, days, shop+"/theme/yarn.lock", shop+"/widgets/pnpm-lock.yaml", shop+"/jobs/uv.lock",
		shop+"/jobs/.venv/lib/python3.12/site-packages/flask-"+flask+".dist-info/METADATA")
}

// lockInfo gives lab lockfiles metadata, so file walks list them and their
// age can be read.
func lockInfo(f *sys.Fake, days int, paths ...string) {
	for _, p := range paths {
		f.Infos[p] = sys.FileInfo{Path: p, Mode: 0o644, ModTime: time.Now().Add(-time.Duration(days) * 24 * time.Hour)}
	}
}
