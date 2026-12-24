package report

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Inventory is the software a scan found. It is collected only when the
// CycloneDX format is asked for, and it is never part of report.json.
type Inventory struct {
	OS        string // ID in os-release, for example debian
	OSVersion string // VERSION_ID in os-release
	Packages  []Package
	Gaps      []string // what could not be read in full
	Simulated bool     // a lab server, not a real machine
}

// Package is one installed package or library. Ecosystem is an OSV ecosystem
// name, such as npm or Debian:12.
type Package struct {
	Ecosystem, Name, Version string
	Heuristic                bool // the version was guessed from a file name
}

// ErrNoInventory is returned for the CycloneDX form of a report that carries
// no inventory, such as one read back from report.json.
var ErrNoInventory = errors.New("the report does not hold the list of packages: write it during a scan with  openvapt scan --format cyclonedx")

// InventoryNotice is printed whenever the CycloneDX file is written.
const InventoryNotice = "The CycloneDX file lists the software of this machine and its versions. It tells a reader which software the machine runs, so share it with care. It is not signed."

// CycloneDX 1.6, https://cyclonedx.org/docs/1.6/json/. Only the fields used
// here are declared.
type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type cdxComponent struct {
	Type       string        `json:"type"`
	Ref        string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}
type cdxPhase struct {
	Phase string `json:"phase"`
}
type cdxTools struct {
	Components []cdxComponent `json:"components"`
}
type cdxMetadata struct {
	Timestamp  string        `json:"timestamp"`
	Lifecycles []cdxPhase    `json:"lifecycles"`
	Tools      cdxTools      `json:"tools"`
	Component  cdxComponent  `json:"component"`
	Properties []cdxProperty `json:"properties,omitempty"`
}
type cdxComposition struct {
	Aggregate  string   `json:"aggregate"`
	Assemblies []string `json:"assemblies"`
}
type cdxBOM struct {
	Schema       string           `json:"$schema"`
	BOMFormat    string           `json:"bomFormat"`
	SpecVersion  string           `json:"specVersion"`
	SerialNumber string           `json:"serialNumber,omitempty"`
	Version      int              `json:"version"`
	Metadata     cdxMetadata      `json:"metadata"`
	Components   []cdxComponent   `json:"components"`
	Compositions []cdxComposition `json:"compositions"`
}

// CycloneDX writes the inventory as a CycloneDX 1.6 document. It holds no
// host name and no path, and the same inventory always gives the same order.
func (r *Report) CycloneDX() ([]byte, error) {
	inv := r.Inventory
	if inv == nil {
		return nil, ErrNoInventory
	}
	const osRef = "operating-system"
	b := cdxBOM{
		Schema: "http://cyclonedx.org/schema/bom-1.6.schema.json", BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Metadata: cdxMetadata{
			Timestamp:  r.Scan.Finished.UTC().Format(time.RFC3339),
			Lifecycles: []cdxPhase{{"operations"}},
			Tools:      cdxTools{[]cdxComponent{{Type: "application", Name: r.Tool.Name, Version: r.Tool.Version}}},
			Component:  cdxComponent{Type: "operating-system", Ref: osRef, Name: inv.OS, Version: inv.OSVersion},
		},
		Components: []cdxComponent{},
		// Never "complete": software that no package manager and no lock file
		// knows about is not in the list.
		Compositions: []cdxComposition{{"unknown", []string{osRef}}},
	}
	if inv.OS == "" {
		b.Metadata.Component.Name = "unknown"
	}
	b.Metadata.Properties = append(b.Metadata.Properties, cdxProperty{"openvapt:libraries-searched", "Web document roots, /srv and /opt"})
	if inv.Simulated {
		b.Metadata.Properties = append(b.Metadata.Properties, cdxProperty{"openvapt:simulated", "A simulated lab server, not a real machine"})
	}
	if len(inv.Gaps) > 0 {
		b.Compositions[0].Aggregate = "incomplete"
		for _, g := range inv.Gaps {
			b.Metadata.Properties = append(b.Metadata.Properties, cdxProperty{"openvapt:incomplete", termText(g)})
		}
	}
	for _, p := range inv.Packages {
		p.Name, p.Version = termText(p.Name), termText(p.Version)
		c := cdxComponent{Type: "library", Name: p.Name, Version: p.Version, PURL: p.purl(inv)}
		if c.Ref = c.PURL; c.PURL == "" {
			c.Ref = p.Ecosystem + "/" + p.Name + "@" + p.Version
		}
		if p.Ecosystem == "WordPress:Core" {
			c.Type = "application"
		}
		if p.Heuristic {
			c.Properties = []cdxProperty{{"openvapt:version-source", "File name or file header, not a package manager"}}
		}
		b.Components = append(b.Components, c)
	}
	// One entry for each package and version, however often it was found. A
	// version from a package manager comes before one from a file name.
	slices.SortFunc(b.Components, func(x, y cdxComponent) int {
		if n := strings.Compare(x.Ref, y.Ref); n != 0 {
			return n
		}
		return len(x.Properties) - len(y.Properties)
	})
	b.Components = slices.CompactFunc(b.Components, func(x, y cdxComponent) bool { return x.Ref == y.Ref })

	body, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	// The serial number is a UUID of version 8, made from the content.
	h := sha256.Sum256(body)
	h[6], h[8] = h[6]&0x0f|0x80, h[8]&0x3f|0x80
	b.SerialNumber = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
	return json.MarshalIndent(b, "", "  ")
}

// purl is the package URL of p, or "" for a kind of package that has no purl
// type (https://github.com/package-url/purl-spec).
func (p Package) purl(inv *Inventory) string {
	name, version := p.Name, p.Version
	family, _, _ := strings.Cut(p.Ecosystem, ":")
	kind := map[string]string{"npm": "npm", "PyPI": "pypi", "Packagist": "composer", "RubyGems": "gem", "Go": "golang", "crates.io": "cargo", "Debian": "deb", "Ubuntu": "deb", "Alpine": "apk",
		"Red Hat": "rpm", "AlmaLinux": "rpm", "Rocky Linux": "rpm", "SUSE": "rpm", "openSUSE": "rpm"}[family]
	var qualifiers []string
	switch kind {
	case "":
		return ""
	case "composer":
		name = strings.ToLower(name)
	case "golang":
		version = goVersion(name, version)
		name = strings.ToLower(name)
	case "deb", "apk":
		name = strings.ToLower(family + "/" + name)
	case "rpm":
		vendor := map[string]string{"Red Hat": "redhat", "Rocky Linux": "rocky"}[family]
		if vendor == "" {
			vendor = strings.ToLower(family)
		}
		name = vendor + "/" + name
		if epoch, rest, ok := strings.Cut(version, ":"); ok {
			version = rest
			if epoch != "0" {
				qualifiers = append(qualifiers, "epoch="+purlEscape(epoch))
			}
		}
	}
	if (kind == "deb" || kind == "apk" || kind == "rpm") && inv.OS != "" {
		qualifiers = append(qualifiers, "distro="+purlEscape(strings.Trim(inv.OS+"-"+inv.OSVersion, "-")))
	}
	segments := strings.Split(name, "/")
	for i, s := range segments {
		segments[i] = purlEscape(s)
	}
	out := "pkg:" + kind + "/" + strings.Join(segments, "/") + "@" + purlEscape(version)
	if len(qualifiers) > 0 {
		slices.Sort(qualifiers)
		out += "?" + strings.Join(qualifiers, "&")
	}
	return out
}

// goVersion puts back the parts of a module version that the inventory leaves
// out for the comparison with advisories: the v in front, and +incompatible,
// which Go adds from major version 2 on when the module path has no /v2.
func goVersion(module, version string) string {
	major, _, _ := strings.Cut(version, ".")
	n, _ := strconv.Atoi(major)
	if n >= 2 && !strings.HasPrefix(module, "gopkg.in/") && !strings.HasSuffix(module, "/v"+major) {
		version += "+incompatible"
	}
	return "v" + version
}

// purlEscape percent-encodes every byte that a purl does not allow as it is.
func purlEscape(s string) string {
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(".-_~:", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
