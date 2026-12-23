package collect

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// yarn.lock and pnpm-lock.yaml. Both are written by a program in one fixed
// layout, two spaces for each level, so the parsers here read that layout line
// by line and nothing more of YAML. A line that does not fit it means the file
// was edited, cut off or written by a newer version: the packages found are
// still returned, with ok false.

var (
	npmName    = regexp.MustCompile(`^(@[A-Za-z0-9~._-]+/)?[A-Za-z0-9~._-]+$`)
	npmVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	lockField  = regexp.MustCompile(`^([A-Za-z_]+):(?: (.*))?$`)
	yarnField  = regexp.MustCompile(`^([A-Za-z]+)(?: (.+)|:)$`)
	yarnV1Head = regexp.MustCompile(`(?i)^#\s+yarn\s+lockfile\s+v1$`)
	pnpmMajor  = regexp.MustCompile(`^([569])(\.\d+)?(-inlineSpecifiers)?$`)
	localType  = regexp.MustCompile(`^\{(.*, )?type: directory(, .*)?\}$`)
)

// npmSet collects packages by name and version, each pair once.
type npmSet struct {
	found map[[2]string]bool
	bad   bool // something was not understood
}

func (n *npmSet) add(name, version string) {
	if !npmName.MatchString(name) || !npmVersion.MatchString(version) {
		n.bad = true
		return
	}
	if n.found == nil {
		n.found = map[[2]string]bool{}
	}
	n.found[[2]string{name, version}] = true
}

// npmItems lists a set of names and versions in a fixed order.
func npmItems(found map[[2]string]bool, path string) []Installed {
	out := make([]Installed, 0, len(found))
	for nv := range found {
		out = append(out, Installed{Ecosystem: "npm", Package: nv[0], Version: nv[1], Path: path})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// lockLine splits a line into its indentation and text.
func lockLine(l string) (indent int, text string) {
	l = strings.TrimSuffix(l, "\r")
	text = strings.TrimLeft(l, " ")
	return len(l) - len(text), text
}

// lockScalar reads a plain, single quoted or double quoted value.
func lockScalar(s string) (string, bool) {
	switch {
	case strings.HasPrefix(s, `"`):
		var v string
		err := json.Unmarshal([]byte(s), &v)
		return v, err == nil
	case strings.HasPrefix(s, "'"):
		if len(s) < 2 || !strings.HasSuffix(s, "'") {
			return "", false
		}
		v := strings.ReplaceAll(s[1:len(s)-1], "''", "\x00")
		return strings.ReplaceAll(v, "\x00", "'"), !strings.Contains(v, "'")
	}
	return s, s != "" && !strings.ContainsAny(s, "\t\"'")
}

// splitLocator splits name@reference; a scope starts with an @ of its own.
func splitLocator(s string) (name, ref string) {
	if s == "" {
		return "", ""
	}
	if i := strings.Index(s[1:], "@"); i >= 0 {
		return s[:i+1], s[i+2:]
	}
	return s, ""
}

// localRef reports whether a reference names a folder of the project itself
// (a workspace, a link or a copied folder). That is the owner's own code, not
// a published package. A packed file (.tgz) and a git address are kept.
func localRef(ref string) bool {
	for _, p := range []string{"workspace:", "link:", "portal:"} {
		if strings.HasPrefix(ref, p) {
			return true
		}
	}
	file, ok := strings.CutPrefix(ref, "file:")
	if !ok && !strings.HasPrefix(ref, "./") && !strings.HasPrefix(ref, "../") && !strings.HasPrefix(ref, "/") {
		return false
	}
	file, _, _ = strings.Cut(file, "#")
	file, _, _ = strings.Cut(file, "::")
	return !strings.HasSuffix(file, ".tgz") && !strings.HasSuffix(file, ".tar.gz") && !strings.HasSuffix(file, ".tar")
}

// yarnLock reads yarn.lock of Yarn 1 and of Yarn 2 and later (Berry).
func yarnLock(text, path string) ([]Installed, bool) {
	lines := strings.Split(text, "\n")
	for _, l := range lines {
		l = strings.TrimSuffix(l, "\r")
		if yarnV1Head.MatchString(l) {
			return yarnClassic(lines, path)
		}
		if l != "" && !strings.HasPrefix(l, "#") {
			break
		}
	}
	return yarnBerry(lines, path)
}

// yarnPatterns splits the head of a Yarn 1 entry: one or more name@range,
// each plain or as a JSON string, with a colon at the end.
func yarnPatterns(l string) ([]string, bool) {
	var out []string
	for {
		var p string
		if q, err := strconv.QuotedPrefix(l); err == nil && strings.HasPrefix(l, `"`) {
			if json.Unmarshal([]byte(q), &p) != nil {
				return nil, false
			}
			l = l[len(q):]
		} else {
			i := strings.IndexAny(l, `,:" `)
			if i < 0 {
				return nil, false
			}
			p, l = l[:i], l[i:]
		}
		if p == "" {
			return nil, false
		}
		out = append(out, p)
		if l == ":" {
			return out, true
		}
		var more bool
		if l, more = strings.CutPrefix(l, ", "); !more {
			return nil, false
		}
	}
}

func yarnClassic(lines []string, path string) ([]Installed, bool) {
	var set npmSet
	var patterns []string
	version := ""
	flush := func() {
		for _, p := range patterns {
			name, ref := splitLocator(p)
			if localRef(ref) {
				continue
			}
			// "npm:real-name@range" is an alias for another package.
			if real, ok := strings.CutPrefix(ref, "npm:"); ok {
				if n, _ := splitLocator(real); npmName.MatchString(n) && !digitStart(n) {
					name = n
				}
			}
			set.add(name, version)
		}
		patterns, version = nil, ""
	}
	for _, l := range lines {
		indent, t := lockLine(l)
		switch {
		case t == "" || strings.HasPrefix(t, "#"):
		case indent == 0:
			flush()
			var ok bool
			if patterns, ok = yarnPatterns(t); !ok {
				set.bad = true
			}
		case indent == 2 && patterns != nil:
			m := yarnField.FindStringSubmatch(t)
			if m == nil {
				set.bad = true
			} else if m[1] == "version" {
				version, _ = lockScalar(m[2])
			}
		case indent < 4 || patterns == nil:
			set.bad = true
		}
	}
	flush()
	return npmItems(set.found, path), !set.bad
}

func digitStart(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

func yarnBerry(lines []string, path string) ([]Installed, bool) {
	var set npmSet
	var fields map[string]string
	meta, head := false, false // head: the head of an entry goes on on the next line
	flush := func() {
		switch {
		case fields == nil:
		case fields["__metadata"] != "":
			if n, err := strconv.Atoi(fields["version"]); err != nil || n < 1 {
				set.bad = true
			}
		default:
			// The resolution holds the real name of an alias.
			name, ref := splitLocator(fields["resolution"])
			if ref == "" {
				set.bad = true
			} else if !localRef(ref) {
				set.add(name, fields["version"])
			}
		}
		fields = nil
	}
	for _, l := range lines {
		indent, t := lockLine(l)
		switch {
		case t == "" || strings.HasPrefix(t, "#"):
		case indent == 0 && strings.HasPrefix(t, "? ") && !head:
			flush() // a head over 1024 characters has its colon on the next line
			head = true
		case indent == 0:
			if head != (t == ":") || !strings.HasSuffix(t, ":") {
				set.bad = true
			}
			flush()
			head, fields = false, map[string]string{}
			if t == "__metadata:" {
				meta, fields["__metadata"] = true, "yes"
			}
		case indent == 2 && fields != nil:
			m := lockField.FindStringSubmatch(t)
			if m == nil {
				set.bad = true
			} else if m[1] == "version" || m[1] == "resolution" {
				v, ok := lockScalar(m[2])
				if !ok {
					set.bad = true
				}
				fields[m[1]] = v
			}
		case indent < 4 || fields == nil:
			set.bad = true
		}
	}
	flush()
	return npmItems(set.found, path), meta && !head && !set.bad
}

// pnpmLock reads the packages section of pnpm-lock.yaml, lockfile versions 5,
// 6 and 9. pnpm 11 and later can write two documents into the file.
func pnpmLock(text, path string) ([]Installed, bool) {
	type entry struct {
		key, name, version string
		resolved, local    bool
	}
	var set npmSet
	var e *entry
	major, known := "", false
	inPackages, head, inResolution := false, false, false
	flush := func() {
		if e == nil {
			return
		}
		name, version := e.name, e.version
		if name == "" || version == "" {
			n, v := pnpmKey(e.key, major)
			if name == "" {
				name = n
			}
			if version == "" {
				version = v
			}
		}
		switch {
		case !e.resolved: // every entry has one, so the file was cut or edited
			set.bad = true
		case !e.local:
			set.add(name, version)
		}
		e, inResolution = nil, false
	}
	start := func(key string) {
		flush()
		k, ok := lockScalar(key)
		if !ok {
			set.bad = true
		}
		e = &entry{key: k}
	}
	field := func(t string) {
		m := lockField.FindStringSubmatch(t)
		if m == nil {
			set.bad = true
			return
		}
		inResolution = m[1] == "resolution"
		switch m[1] {
		case "resolution":
			e.resolved, e.local = true, localType.MatchString(m[2])
		case "name", "version":
			v, ok := lockScalar(m[2])
			if !ok {
				set.bad = true
			}
			if m[1] == "name" {
				e.name = v
			} else {
				e.version = v
			}
		}
	}
	for _, l := range strings.Split(text, "\n") {
		indent, t := lockLine(l)
		switch {
		case t == "" || indent == 0 && strings.HasPrefix(t, "#"):
		case indent == 0:
			flush()
			inPackages = false
			if t == "---" {
				major = ""
				continue
			}
			m := lockField.FindStringSubmatch(t)
			switch {
			case m == nil:
				set.bad = true
			case m[1] == "lockfileVersion":
				v, _ := lockScalar(m[2])
				if x := pnpmMajor.FindStringSubmatch(v); x != nil {
					major, known = x[1], true
				} else {
					set.bad = true
				}
			case m[1] == "packages" && m[2] != "{}":
				inPackages = major != "" && m[2] == ""
				set.bad = set.bad || !inPackages
			}
		case !inPackages:
		case head: // the value of a head over 1024 characters
			head = false
			rest, ok := strings.CutPrefix(t, ": ")
			if indent != 2 || !ok {
				set.bad = true
				continue
			}
			field(rest)
		case indent == 2 && strings.HasPrefix(t, "? "):
			start(t[2:])
			head = true
		case indent == 2:
			key, ok := strings.CutSuffix(t, ":")
			if !ok {
				set.bad = true
			}
			start(key)
		case indent == 4 && e != nil:
			field(t)
		case indent < 4 || e == nil:
			set.bad = true
		case indent == 6 && inResolution && t == "type: directory":
			e.local = true
		}
	}
	flush()
	return npmItems(set.found, path), known && !head && !set.bad
}

// pnpmKey reads the name and version out of the key of a package: version 5
// writes /name/1.2.3_peers, version 6 /name@1.2.3(peers) and version 9
// name@1.2.3. A package from another registry has its host name in front. The
// result is empty when the key holds no version, as for a git address.
func pnpmKey(key, major string) (name, version string) {
	key, _, _ = strings.Cut(key, "(")
	if major == "9" {
		return splitLocator(key)
	}
	_, key, ok := strings.Cut(key, "/")
	if !ok {
		return "", ""
	}
	if major == "6" {
		return splitLocator(key)
	}
	parts := strings.SplitN(key, "/", 3)
	if strings.HasPrefix(key, "@") && len(parts) == 3 {
		name, version = parts[0]+"/"+parts[1], parts[2]
	} else if len(parts) == 2 {
		name, version = parts[0], parts[1]
	}
	version, _, _ = strings.Cut(version, "_")
	return name, version
}
