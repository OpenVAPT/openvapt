package collect

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// ConfigFile is one parsed configuration file.
type ConfigFile struct {
	Path     string
	Values   map[string][]string // lower-case key (dash options keep their case) -> values in file order
	Complete bool
}

// ReadOwnerAware reads a configuration file. Files in home folders belong to
// user accounts and files under /var/lib (for example the PostgreSQL data
// folder /var/lib/pgsql, owned by the postgres account) belong to service
// accounts, so a symbolic link there is never followed: a scan running as
// root would otherwise read whatever file the account points it at. System
// files under /etc, where links are normal, are read as usual.
func ReadOwnerAware(ctx context.Context, s sys.System, path string) (sys.ReadResult, error) {
	for _, pre := range []string{"/home/", "/root/", "/var/lib/"} {
		if strings.HasPrefix(path, pre) {
			return sys.ReadFileNoFollow(ctx, s, path)
		}
	}
	return s.ReadFile(ctx, path)
}

// ReadConfigs reads every file matching the glob patterns and parses simple
// "key value", "key = value" or "key: value" lines. Comments starting with
// '#' or ';' are ignored. It is a deliberately small parser for the many
// daemons whose configuration follows this shape (redis, mongod YAML top
// level keys, mysqld, postfix, login.defs, sysctl.d, php.ini, smb.conf).
func ReadConfigs(ctx context.Context, s sys.System, patterns ...string) []ConfigFile {
	out, _ := ReadConfigsGap(ctx, s, patterns...)
	return out
}

// LinkGapMessage is the Incomplete message of a check whose configuration
// file was refused by ReadOwnerAware or may not be opened.
const LinkGapMessage = "A configuration file or folder may not be opened by the user running the scan, or a file is, or is reached through, a symbolic link in a folder that a user or service account owns (for example a data folder moved to another disk, such as a relocated /var/lib/pgsql/data), or is not a regular file. It was not read, so the setting could not be judged. Check it by hand"

// ReadConfigsGap is ReadConfigs that also returns, in refused, every path
// that exists but was not read because ReadOwnerAware refuses it: a
// symbolic link (or a path through one) in a folder a user or service
// account owns, or something that is not a regular file. The same goes for a
// path that the user running the scan may not open. A check must
// report Incomplete for those instead of treating the file as absent.
func ReadConfigsGap(ctx context.Context, s sys.System, patterns ...string) (out []ConfigFile, refused []string) {
	seen := map[string]bool{}
	var paths []string
	for _, p := range patterns {
		if !strings.ContainsAny(p, "*?[") {
			if !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
			continue
		}
		m, err := s.Glob(p)
		if errors.Is(err, fs.ErrPermission) {
			refused = append(refused, p)
		}
		sort.Strings(m)
		for _, x := range m {
			if !seen[x] {
				seen[x] = true
				paths = append(paths, x)
			}
		}
	}
	for _, p := range paths {
		r, err := ReadOwnerAware(ctx, s, p)
		if err != nil {
			if errors.Is(err, sys.ErrNotRegular) || errors.Is(err, fs.ErrPermission) {
				refused = append(refused, p)
			}
			continue
		}
		out = append(out, ConfigFile{Path: p, Values: ParseKV(string(r.Data)), Complete: r.Complete})
	}
	return out, refused
}

// ParseKV parses key/value lines. Section headers like "[mysqld]" are kept
// as a prefix ("mysqld.key") so INI-style files can be queried precisely.
func ParseKV(text string) map[string][]string {
	m := map[string][]string{}
	section := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(nil, len(text)+1) // no line is too long
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		if i := strings.Index(line, " #"); i > 0 {
			line = strings.TrimSpace(line[:i])
		}
		k, v := splitKV(line)
		k = strings.TrimSpace(k)
		if !strings.HasPrefix(k, "-") {
			// Command-line option files (memcached.conf) are case-sensitive:
			// -u is the run-as user and -U is the UDP port, so dash options
			// keep their case. Every other key is lower-cased.
			k = strings.ToLower(k)
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k == "" {
			continue
		}
		if section != "" {
			m[section+"."+k] = append(m[section+"."+k], v)
		}
		m[k] = append(m[k], v)
	}
	return m
}

// splitKV splits one configuration line into key and value. A line whose
// first separator is white space ("bind ::1", "-l ::1") is split there, so
// the colons of an IPv6 address or the equals sign of a later word never
// become the separator. "key = value", "key=value" and "key: value" are
// split at the equals sign or colon.
func splitKV(line string) (string, string) {
	w := strings.IndexAny(line, " \t")
	if strings.HasPrefix(line, "-") {
		if w < 0 {
			return line, ""
		}
		return line[:w], line[w+1:]
	}
	i := strings.IndexAny(line, "=:")
	if i > 0 && (w < 0 || i < w) {
		return line[:i], line[i+1:]
	}
	if w < 0 {
		return line, ""
	}
	rest := strings.TrimLeft(line[w:], " \t")
	if strings.HasPrefix(rest, "=") {
		return line[:w], rest[1:]
	}
	if strings.HasPrefix(rest, ":") && (len(rest) == 1 || rest[1] == ' ' || rest[1] == '\t') {
		return line[:w], rest[1:]
	}
	return line[:w], rest
}

// First returns the first value of key across files, the file it came from,
// and whether it was found.
func First(files []ConfigFile, key string) (string, string, bool) {
	for _, f := range files {
		if v, ok := f.Values[strings.ToLower(key)]; ok && len(v) > 0 {
			return v[0], f.Path, true
		}
	}
	return "", "", false
}

// Last returns the last value of key across files in the order given, the
// file it came from, and whether it was found. Use it for configuration
// systems where files are applied in order and a later assignment overrides
// an earlier one (systemd drop-ins, sysctl.d, libpwquality).
func Last(files []ConfigFile, key string) (string, string, bool) {
	for i := len(files) - 1; i >= 0; i-- {
		if v, ok := files[i].Values[strings.ToLower(key)]; ok && len(v) > 0 {
			return v[len(v)-1], files[i].Path, true
		}
	}
	return "", "", false
}

// DropIns lists the *.conf drop-in files of the given directories in the
// order systemd-style tools apply them: sorted by file name regardless of
// directory, where a file in an earlier directory replaces a file of the
// same name in a later one. Pass the directories from highest to lowest
// precedence, for example /etc/x.d, /run/x.d, /usr/lib/x.d.
func DropIns(s sys.System, dirs ...string) []string {
	winner := map[string]string{}
	for i := len(dirs) - 1; i >= 0; i-- {
		files, _ := s.Glob(strings.TrimSuffix(dirs[i], "/") + "/*.conf")
		for _, f := range files {
			winner[f[strings.LastIndex(f, "/")+1:]] = f
		}
	}
	names := make([]string, 0, len(winner))
	for n := range winner {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, winner[n])
	}
	return out
}
