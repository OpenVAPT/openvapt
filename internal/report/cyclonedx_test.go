package report

import (
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPURL(t *testing.T) {
	inv := &Inventory{OS: "debian", OSVersion: "12"}
	for _, c := range []struct{ eco, name, version, want string }{
		{"Debian:12", "libstdc++6", "12.2.0-14+deb12u1", "pkg:deb/debian/libstdc%2B%2B6@12.2.0-14%2Bdeb12u1?distro=debian-12"},
		{"Debian:12", "attr", "1:2.5.1~rc1-4", "pkg:deb/debian/attr@1:2.5.1~rc1-4?distro=debian-12"},
		{"Ubuntu:24.04:LTS", "curl", "8.5.0-2ubuntu10", "pkg:deb/ubuntu/curl@8.5.0-2ubuntu10?distro=debian-12"},
		{"Alpine:v3.20", "busybox", "1.36.1-r29", "pkg:apk/alpine/busybox@1.36.1-r29?distro=debian-12"},
		{"Red Hat:enterprise_linux:9", "openssl", "1:3.0.7-27.el9", "pkg:rpm/redhat/openssl" + "@" + "3.0.7-27.el9?distro=debian-12&epoch=1"},
		{"AlmaLinux:9", "ImageMagick", "0:7.1-1.el9", "pkg:rpm/almalinux/ImageMagick" + "@" + "7.1-1.el9?distro=debian-12"},
		{"Rocky Linux:9", "bash", "0:5.1.8-9.el9", "pkg:rpm/rocky/bash" + "@" + "5.1.8-9.el9?distro=debian-12"},
		{"SUSE:Linux Enterprise 15 SP5", "bash", "0:4.4-1", "pkg:rpm/suse/bash@4.4-1?distro=debian-12"},
		{"openSUSE:Leap 15.6", "bash", "0:4.4-1", "pkg:rpm/opensuse/bash@4.4-1?distro=debian-12"},
		{"npm", "@angular/animation", "12.3.1", "pkg:npm/%40angular/animation@12.3.1"},
		{"npm", "JSONStream", "1.3.5+build", "pkg:npm/JSONStream@1.3.5%2Bbuild"},
		{"PyPI", "ruamel-yaml", "1!0.18", "pkg:pypi/ruamel-yaml@1%210.18"},
		{"Packagist", "Symfony/HTTP-Kernel", "6.4.0", "pkg:composer/symfony/http-kernel@6.4.0"},
		{"RubyGems", "rack", "2.2.3", "pkg:gem/rack@2.2.3"},
		{"Go", "github.com/Azure/azure-sdk", "68.0.0", "pkg:golang/github.com/azure/azure-sdk@v68.0.0%2Bincompatible"},
		{"Go", "github.com/x/y/v2", "2.1.0", "pkg:golang/github.com/x/y/v2@v2.1.0"},
		{"Go", "gopkg.in/yaml.v3", "3.0.1", "pkg:golang/gopkg.in/yaml.v3@v3.0.1"},
		{"Go", "golang.org/x/net", "0.17.0", "pkg:golang/golang.org/x/net@v0.17.0"},
		{"crates.io", "rand", "0.7.2", "pkg:cargo/rand@0.7.2"},
		{"npm", "a?b#c d%é", "1", "pkg:npm/a%3Fb%23c%20d%25%C3%A9@1"},
		{"WordPress:Core", "wordpress", "6.5", ""},
	} {
		if got := (Package{Ecosystem: c.eco, Name: c.name, Version: c.version}).purl(inv); got != c.want {
			t.Errorf("%s %s: got %s, want %s", c.eco, c.name, got, c.want)
		}
	}
	if got := (Package{Ecosystem: "Debian:12", Name: "a", Version: "1"}).purl(&Inventory{OS: "debian"}); got != "pkg:deb/debian/a@1?distro=debian" {
		t.Errorf("without a release: %s", got)
	}
}

func TestCycloneDX(t *testing.T) {
	r := &Report{Tool: Tool{Name: "OpenVAPT", Version: "v9.9.9"}, Scan: Scan{Host: "secret-host", Finished: time.Date(2026, 12, 24, 1, 2, 3, 0, time.UTC), Sites: []string{"secret.example.test"}}}
	if _, err := r.CycloneDX(); !errors.Is(err, ErrNoInventory) {
		t.Fatalf("without an inventory: %v", err)
	}
	r.Inventory = &Inventory{OS: "debian", OSVersion: "12", Packages: []Package{
		{"npm", "jquery", "3.7.1", true}, {"npm", "jquery", "3.7.1", false}, {"npm", "jquery", "1.0.0", true},
		{"WordPress:Core", "wordpress", "6.5", false}, {"Debian:12", "bash", "5.2", false}, {"npm", "x\x1b[31m\n\"", "1.0.0", false},
	}}
	name, data, err := r.Render("cyclonedx")
	if err != nil || name != "report.cdx.json" {
		t.Fatal(name, err)
	}
	var b cdxBOM
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	if b.BOMFormat != "CycloneDX" || b.SpecVersion != "1.6" || b.Version != 1 || b.Metadata.Timestamp != "2026-12-24T01:02:03Z" || b.Metadata.Component.Name != "debian" {
		t.Errorf("head: %+v", b)
	}
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(b.SerialNumber) {
		t.Errorf("serial number %q", b.SerialNumber)
	}
	if len(b.Compositions) != 1 || b.Compositions[0].Aggregate != "unknown" {
		t.Errorf("compositions: %+v", b.Compositions)
	}
	var refs []string
	for _, c := range b.Components {
		refs = append(refs, c.Ref)
		if c.Ref == "pkg:npm/jquery@3.7.1" && len(c.Properties) > 0 || c.Ref == "pkg:npm/jquery@1.0.0" && len(c.Properties) != 1 {
			t.Errorf("version source of %s: %+v", c.Ref, c.Properties)
		}
	}
	if len(refs) != 5 || !slices.IsSorted(refs) {
		t.Errorf("components: %q", refs)
	}
	if s := string(data); strings.Contains(s, "secret") || strings.Contains(s, "\x1b") {
		t.Errorf("the file names the host or a site, or holds a control character:\n%s", s)
	}
	// The order in which packages were found does not matter.
	slices.Reverse(r.Inventory.Packages)
	if again, _ := r.CycloneDX(); string(again) != string(data) {
		t.Error("the same inventory in another order gives another file")
	}
	r.Inventory.Gaps = []string{"cut off"}
	data, _ = r.CycloneDX()
	if s := string(data); !strings.Contains(s, `"aggregate": "incomplete"`) || !strings.Contains(s, "cut off") {
		t.Errorf("an incomplete inventory is not marked:\n%s", s)
	}
	if j, _ := r.JSON(); strings.Contains(string(j), "jquery") || strings.Contains(strings.ToLower(string(j)), "inventory") {
		t.Error("report.json holds the inventory")
	}
}

func TestCycloneDXEmptyInventory(t *testing.T) {
	r := &Report{Inventory: &Inventory{Gaps: []string{"nothing could be read"}}}
	data, err := r.CycloneDX()
	if err != nil || !strings.Contains(string(data), `"components": []`) || !strings.Contains(string(data), `"incomplete"`) {
		t.Errorf("%v\n%s", err, data)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := r.WriteAll(dir, []string{"cyclonedx"})
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if st, _ := os.Stat(files[0]); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
}
