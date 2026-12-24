package network

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// Small parsers for configuration formats that do not fit the key/value
// model of collect.ParseKV: ini files with sections (smb.conf, rsyncd.conf,
// grafana.ini, xrdp.ini), BIND's brace syntax and Postfix main.cf with its
// continuation lines. They only read text that a check already holds.

// confText is one configuration file as read from disk.
type confText struct {
	Path string
	Text string
}

// readTexts reads every file matching the patterns (plain paths or globs),
// in the order given, each file once. complete is false when a file was
// truncated by the read limit, or exists but was refused (a symbolic link
// in a folder a user or service account owns, or not a regular file).
func readTexts(ctx context.Context, s sys.System, patterns ...string) (files []confText, complete bool) {
	complete = true
	seen := map[string]bool{}
	for _, p := range patterns {
		paths := []string{p}
		if strings.ContainsAny(p, "*?[") {
			var err error
			paths, err = s.Glob(p)
			if errors.Is(err, fs.ErrPermission) {
				complete = false
			}
			sort.Strings(paths)
		}
		for _, path := range paths {
			if seen[path] {
				continue
			}
			seen[path] = true
			r, err := readUserAware(ctx, s, path)
			if err != nil {
				if errors.Is(err, sys.ErrNotRegular) || errors.Is(err, fs.ErrPermission) {
					complete = false // refused (a symbolic link in an account's folder) or not permitted, not absent
				}
				continue
			}
			files = append(files, confText{Path: path, Text: string(r.Data)})
			complete = complete && r.Complete
		}
	}
	return files, complete
}

// readUserAware reads a configuration file without following a symbolic
// link in a folder that belongs to a user or service account (see
// collect.ReadOwnerAware).
func readUserAware(ctx context.Context, s sys.System, path string) (sys.ReadResult, error) {
	return collect.ReadOwnerAware(ctx, s, path)
}

func textPaths(files []confText) string {
	var p []string
	for _, f := range files {
		p = append(p, f.Path)
	}
	return strings.Join(p, ", ")
}

// textRun builds the Run function of a check that reads a set of text
// configuration files and reports the weak settings eval finds in them.
// notes are shown as evidence on a Pass, so the reader sees what was judged.
func textRun(patterns []string, failMsg, passMsg string, eval func(files []confText) (bad, notes []string)) func(context.Context, sys.System) []check.Result {
	return func(ctx context.Context, s sys.System) []check.Result {
		files, complete := readTexts(ctx, s, patterns...)
		if len(files) == 0 {
			if !complete {
				return []check.Result{check.IncompleteR(strings.Join(patterns, ", "), collect.LinkGapMessage)}
			}
			return []check.Result{check.SkipR(strings.Join(patterns, ", "), "Configuration was not found")}
		}
		target := textPaths(files)
		bad, notes := eval(files)
		if len(bad) > 0 {
			return []check.Result{check.FailR(target, failMsg, bad...)}
		}
		if !complete {
			return []check.Result{check.IncompleteR(target, "Configuration input was truncated, or a file was not read because the user running the scan may not open it or because it is a symbolic link in a folder an account owns")}
		}
		return []check.Result{check.PassR(target, passMsg, notes...)}
	}
}

// iniSection is one section of an ini file. Keys are lower-case with every
// space removed, because Samba and rsync ignore white space inside parameter
// names ("guest ok", "guestok" and "Guest  OK" are the same parameter).
type iniSection struct {
	Name string
	KV   map[string]string
}

func iniKey(k string) string {
	return strings.ToLower(strings.Join(strings.Fields(k), ""))
}

// parseINI reads an ini file: comments start with # or ; at the start of a
// line, a trailing backslash continues a line, and a later assignment of a
// key replaces an earlier one. Lines before the first header are returned
// in a section with an empty name.
func parseINI(text string) []iniSection {
	out := []iniSection{{Name: "", KV: map[string]string{}}}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSpace(strings.TrimSuffix(line, "\\")) + " " + strings.TrimSpace(lines[i])
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			out = append(out, iniSection{Name: strings.ToLower(strings.TrimSpace(line[1 : len(line)-1])), KV: map[string]string{}})
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[len(out)-1].KV[iniKey(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out
}

// iniGet returns the value of the first key that is set in the section.
func (s iniSection) get(keys ...string) (string, bool) {
	for _, k := range keys {
		if v, ok := s.KV[iniKey(k)]; ok {
			return v, true
		}
	}
	return "", false
}

func truthy(v string) bool { return collect.Truthy(v) }

// stripHash removes # comments (whole lines and trailing) from a file.
func stripHash(text string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

var bindBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)

// bindStrip removes the three comment styles of named.conf (/* */, // and
// #) and returns lower-case text.
func bindStrip(text string) string {
	text = bindBlockComment.ReplaceAllString(text, " ")
	var b strings.Builder
	for _, line := range strings.Split(text, "\n") {
		for _, mark := range []string{"//", "#"} {
			if i := strings.Index(line, mark); i >= 0 {
				line = line[:i]
			}
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return strings.ToLower(b.String())
}

// bindOptions returns the text inside every options { } block.
func bindOptions(stripped string) string {
	var out strings.Builder
	re := regexp.MustCompile(`(^|[\s;}])options\s*\{`)
	for _, m := range re.FindAllStringIndex(stripped, -1) {
		depth := 1
		i := m[1]
		for ; i < len(stripped) && depth > 0; i++ {
			switch stripped[i] {
			case '{':
				depth++
			case '}':
				depth--
			}
		}
		if depth == 0 {
			out.WriteString(stripped[m[1]:i-1] + "\n")
		}
	}
	return out.String()
}

// bindLists returns the address match list of every "<stmt> { ... };"
// statement in the text, one token slice per statement.
func bindLists(stripped, stmt string) [][]string {
	re := regexp.MustCompile(`(?:^|[\s;{}])` + regexp.QuoteMeta(stmt) + `(?:\s+(?:port|dscp|tls|transport)\s+[^\s{;]+)*\s*\{([^{}]*)\}`)
	var out [][]string
	for _, m := range re.FindAllStringSubmatch(stripped, -1) {
		out = append(out, strings.FieldsFunc(m[1], func(r rune) bool { return r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }))
	}
	return out
}

// bindValue returns the last value of a simple "<stmt> value;" statement.
func bindValue(stripped, stmt string) (string, bool) {
	re := regexp.MustCompile(`(?:^|[\s;{}])` + regexp.QuoteMeta(stmt) + `\s+("[^"]*"|[^\s;{}]+)\s*;`)
	m := re.FindAllStringSubmatch(stripped, -1)
	if len(m) == 0 {
		return "", false
	}
	return strings.Trim(m[len(m)-1][1], `"`), true
}

// bindAny reports whether an address match list admits every address.
func bindAny(tokens []string) bool {
	for _, t := range tokens {
		if t == "any" || t == "0.0.0.0/0" || t == "::/0" {
			return true
		}
	}
	return false
}

// postfixConf parses main.cf: a line that starts with white space continues
// the previous parameter, comment lines are skipped, and the last assignment
// of a parameter is the one in effect.
func postfixConf(text string) map[string]string {
	m := map[string]string{}
	last := ""
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(raw)
		if t == "" || t[0] == '#' {
			continue
		}
		if raw[0] == ' ' || raw[0] == '\t' {
			if last != "" {
				m[last] = strings.TrimSpace(m[last] + " " + t)
			}
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			last = ""
			continue
		}
		last = strings.ToLower(strings.TrimSpace(k))
		m[last] = strings.TrimSpace(v)
	}
	return m
}

// listTokens splits a comma or space separated list.
func listTokens(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

// hostOf returns the host part of "host", "host:port", "[v6]:port" or
// "scheme://host:port". The result is empty for an empty value and for a
// bare ":port"; what an empty host means (the default address, or every
// interface) is for the caller to decide per product.
func hostOf(v string) string {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if i := strings.IndexAny(v, "/"); i >= 0 {
		v = v[:i]
	}
	if strings.HasPrefix(v, "[") {
		if i := strings.Index(v, "]"); i > 0 {
			return v[1:i]
		}
	}
	if strings.Count(v, ":") == 1 {
		return v[:strings.Index(v, ":")]
	}
	return v
}

// loopbackHost reports whether a host or address is loopback only. An empty
// host, 0.0.0.0, :: and * mean every interface.
func loopbackHost(h string) bool {
	h = strings.ToLower(strings.Trim(strings.TrimSpace(h), `"'[]`))
	if h == "localhost" || h == "ip6-localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
