package collect

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/vulndb"
)

// Lockfiles beside composer.lock and package-lock.json. Only package names
// and versions are kept; nothing else from these files reaches a report.
// Maven is not read: pom.xml versions often come from properties and parent
// files, so a reliable version cannot be established from one file.
var extraLockfiles = map[string]bool{
	"poetry.lock": true, "Pipfile.lock": true, "requirements.txt": true,
	"Gemfile.lock": true, "go.mod": true, "Cargo.lock": true,
	"uv.lock": true, "yarn.lock": true, "pnpm-lock.yaml": true,
}

var (
	tomlName    = regexp.MustCompile(`(?m)^name\s*=\s*"([^"]+)"`)
	tomlVersion = regexp.MustCompile(`(?m)^version\s*=\s*"([^"]+)"`)
	reqPin      = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;#,]*)`)
	gemSpec     = regexp.MustCompile(`^    ([A-Za-z0-9._-]+) \(([^)]+)\)$`)
	uvLine      = regexp.MustCompile(`^(?:\]|\}|\[[a-z][A-Za-z0-9."_-]*\]|([A-Za-z0-9_-]+) = (.*))$`)
	uvString    = regexp.MustCompile(`^"([A-Za-z0-9][A-Za-z0-9.!+_-]*)"$`)
	uvSource    = regexp.MustCompile(`^\{ (registry|git|url|path|directory|editable|virtual) = ".*\}$`)
	goRequire   = regexp.MustCompile(`^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/\S+)\s+(v\d\S*)`)
)

// tomlPackages reads [[package]] tables (poetry.lock, Cargo.lock).
func tomlPackages(text, eco, path string) []Installed {
	var out []Installed
	for _, block := range strings.Split(text, "[[package]]")[1:] {
		if i := strings.Index(block, "\n["); i >= 0 {
			block = block[:i]
		}
		n, v := tomlName.FindStringSubmatch(block), tomlVersion.FindStringSubmatch(block)
		if n != nil && v != nil {
			name := n[1]
			if eco == "PyPI" {
				name = vulndb.PyPIName(name)
			}
			out = append(out, Installed{Ecosystem: eco, Package: name, Version: v[1], Path: path})
		}
	}
	return out
}

// uvLock reads uv.lock, lockfile version 1. A package whose source is a folder
// of the project itself (editable, virtual, directory) is the owner's own code
// and is left out; a git, url or file source is kept by its name and version.
func uvLock(text, path string) (out []Installed, ok bool) {
	blocks := strings.Split(strings.ReplaceAll("\n"+text, "\r\n", "\n"), "\n[[package]]\n")
	ok = true
	for i, block := range blocks {
		f, sub := map[string]string{}, false
		for _, l := range strings.Split(block, "\n") {
			if l == "" || l[0] == ' ' || l[0] == '#' {
				continue // blank, or the inside of a list
			}
			m := uvLine.FindStringSubmatch(l)
			if m == nil {
				ok = false
				continue
			}
			sub = sub || l[0] == '['
			if !sub && m[1] != "" { // later tables belong to the package, not its name
				f[m[1]] = m[2]
			}
		}
		if i == 0 {
			ok = ok && f["version"] == "1"
			continue
		}
		source := uvSource.FindStringSubmatch(f["source"])
		if source == nil {
			ok = false
		} else if source[1] == "editable" || source[1] == "virtual" || source[1] == "directory" {
			continue
		}
		n, v := uvString.FindStringSubmatch(f["name"]), uvString.FindStringSubmatch(f["version"])
		if n == nil || v == nil {
			ok = false
			continue
		}
		out = append(out, Installed{Ecosystem: "PyPI", Package: vulndb.PyPIName(n[1]), Version: v[1], Path: path})
	}
	return out, ok
}

// distInfo ends the name of the folder that an installer writes for each
// installed Python package: name-version.dist-info, with one dash in it
// (https://packaging.python.org/en/latest/specifications/recording-installed-packages/).
const distInfo = ".dist-info"

var distInfoName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._]*(?:-[A-Za-z0-9._]+)*?)-([0-9][A-Za-z0-9.!+_]*)$`)

// distInfoItem reads the name and version from the path of such a folder. ok
// is false when the name does not have that form.
func distInfoItem(dir string) (item Installed, ok bool) {
	base := strings.TrimSuffix(dir[strings.LastIndex(dir, "/")+1:], distInfo)
	if strings.HasPrefix(base, "~") {
		return item, true // what pip leaves behind when it could not remove a package
	}
	m := distInfoName.FindStringSubmatch(base)
	if m == nil {
		return item, false
	}
	// A dash in the version, as in 1.0-1, is written as an underscore.
	return Installed{Ecosystem: "PyPI", Package: vulndb.PyPIName(m[1]), Version: strings.ReplaceAll(m[2], "_", "-"), Path: dir}, true
}

// ParseLockfile reads one of the extra lockfiles. ok is false when the file
// could not be understood, so the inventory is reported as incomplete.
func ParseLockfile(base, path string, data []byte) (out []Installed, ok bool) {
	text := string(data)
	switch base {
	case "yarn.lock":
		return yarnLock(text, path)
	case "pnpm-lock.yaml":
		return pnpmLock(text, path)
	case "uv.lock":
		return uvLock(text, path)
	case "poetry.lock":
		out = tomlPackages(text, "PyPI", path)
		n := strings.Count(text, "[[package]]")
		return out, len(out) == n && (n > 0 || strings.Contains(text, "[metadata]"))
	case "Cargo.lock":
		out = tomlPackages(text, "crates.io", path)
		n := strings.Count(text, "[[package]]")
		return out, n > 0 && len(out) == n // the project itself is always listed
	case "Pipfile.lock":
		var x map[string]json.RawMessage
		if json.Unmarshal(data, &x) != nil || x["default"] == nil && x["develop"] == nil {
			return nil, false
		}
		ok = true
		for _, sec := range []string{"default", "develop"} {
			var pk map[string]json.RawMessage
			if raw, has := x[sec]; has {
				ok = ok && json.Unmarshal(raw, &pk) == nil
				for n, raw := range pk {
					var p struct{ Version string }
					if json.Unmarshal(raw, &p) != nil {
						ok = false
						continue
					}
					if v := strings.TrimPrefix(p.Version, "=="); v != p.Version && v != "" {
						out = append(out, Installed{Ecosystem: "PyPI", Package: vulndb.PyPIName(n), Version: v, Path: path})
					}
				}
			}
		}
		return out, ok
	case "requirements.txt":
		// Only exact pins (name==version) say what is installed.
		for _, l := range strings.Split(text, "\n") {
			if m := reqPin.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
				out = append(out, Installed{Ecosystem: "PyPI", Package: vulndb.PyPIName(m[1]), Version: m[2], Path: path})
			}
		}
		return out, true
	case "Gemfile.lock":
		in := false
		for _, l := range strings.Split(text, "\n") {
			l = strings.TrimRight(l, "\r")
			switch {
			case strings.TrimSpace(l) == "specs:":
				in, ok = true, true
			case l == "" || !strings.HasPrefix(l, " "):
				in = false
			case in:
				if m := gemSpec.FindStringSubmatch(l); m != nil {
					v := strings.SplitN(m[2], "-", 2)[0] // drop a platform suffix such as -x86_64-linux
					out = append(out, Installed{Ecosystem: "RubyGems", Package: m[1], Version: v, Path: path})
				}
			}
		}
		return out, ok
	case "go.mod":
		for _, l := range strings.Split(text, "\n") {
			l = strings.SplitN(l, "//", 2)[0]
			ok = ok || strings.HasPrefix(strings.TrimSpace(l), "module ")
			if strings.HasPrefix(strings.TrimSpace(l), "module ") || strings.HasPrefix(strings.TrimSpace(l), "go ") {
				continue
			}
			if m := goRequire.FindStringSubmatch(l); m != nil {
				out = append(out, Installed{Ecosystem: "Go", Package: m[1], Version: strings.TrimPrefix(strings.SplitN(m[2], "+", 2)[0], "v"), Path: path})
			}
		}
		return out, ok
	}
	return nil, false
}
