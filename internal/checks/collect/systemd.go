package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/openvapt/openvapt/internal/sys"
)

// ---------- systemd service units ----------

// Unit is one systemd service unit with its drop-in overrides merged in.
type Unit struct {
	Name     string              // e.g. "shop.service"
	Path     string              // the unit file that won (highest precedence)
	DropIns  []string            // drop-in .conf files applied on top
	Values   map[string][]string // lower-case "section.key" -> values in effect
	Custom   bool                // written by the administrator in /etc/systemd/system
	Complete bool                // false if any file was unreadable or truncated
}

// Get returns the last value of a [Service] (or other section) key, or "".
func (u Unit) Get(key string) string {
	v := u.Values[strings.ToLower(key)]
	if len(v) == 0 {
		return ""
	}
	return v[len(v)-1]
}

// All returns every value of a key, for list settings such as Environment.
func (u Unit) All(key string) []string { return u.Values[strings.ToLower(key)] }

// LongRunning reports whether the unit starts a process that stays running
// (anything other than Type=oneshot), which is what attackers can reach.
func (u Unit) LongRunning() bool {
	return u.Get("service.execstart") != "" && !strings.EqualFold(u.Get("service.type"), "oneshot")
}

// RunsAsRoot reports whether the service's main process runs as root:
// no User= (or User=root / 0) and no DynamicUser=yes.
func (u Unit) RunsAsRoot() bool {
	if Truthy(u.Get("service.dynamicuser")) {
		return false
	}
	user := u.Get("service.user")
	return user == "" || user == "root" || user == "0"
}

// Env returns the Environment= variables of the unit as a name -> value map.
func (u Unit) Env() map[string]string {
	out := map[string]string{}
	for _, line := range u.All("service.environment") {
		for _, kv := range splitEnv(line) {
			if k, v, ok := strings.Cut(kv, "="); ok {
				out[k] = v
			}
		}
	}
	return out
}

// Program returns the executable path of the first ExecStart= line, without
// systemd's special prefixes (@, -, :, +, !).
func (u Unit) Program() string {
	f := strings.Fields(u.Get("service.execstart"))
	if len(f) == 0 {
		return ""
	}
	return strings.TrimLeft(f[0], "@-:+!")
}

// Truthy interprets systemd and ini booleans.
func Truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "yes", "true", "on":
		return true
	}
	return false
}

// unitDirs are searched from lowest to highest precedence, so a unit in
// /etc/systemd/system overrides the packaged copy of the same name.
var unitDirs = []string{"/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system", "/etc/systemd/system"}

var unitCache sync.Map // per System, cached for one scan

// maxUnits bounds how many service units one scan reads.
const maxUnits = 400

// unitSet is one scan's view of the service units.
type unitSet struct {
	units  []Unit
	unread []string // unit names left unread because of maxUnits
	denied []string // folders that may not be listed
}

// Units reads the service units (at most maxUnits, units from
// /etc/systemd/system first) and merges their drop-ins.
//
// Symbolic links are resolved through the sys layer. A link to /dev/null
// masks the unit, so the unit is dropped, including the packaged copy of
// the same name. A link to a file outside the unit folders (systemctl link)
// is read as the unit. A link to a file inside a unit folder is an alias or
// an enablement link to a unit that is read from its real location.
func Units(ctx context.Context, s sys.System) []Unit { return loadUnits(ctx, s).units }

func inUnitDir(p string) bool {
	for _, d := range unitDirs {
		if filepath.Dir(p) == d {
			return true
		}
	}
	return false
}

func loadUnits(ctx context.Context, s sys.System) unitSet {
	s = sys.Base(s)
	if v, ok := unitCache.Load(s); ok {
		return v.(unitSet)
	}
	winner := map[string]string{}
	cut := false // a search stopped early: not remembered, so the engine can tell every check
	set := unitSet{}
	for _, dir := range unitDirs {
		files, err := s.Glob(dir + "/*.service")
		cut = cut || errors.Is(err, sys.ErrTooMany)
		if errors.Is(err, fs.ErrPermission) {
			set.denied = append(set.denied, dir)
		}
		for _, f := range files {
			name := filepath.Base(f)
			st, err := s.Stat(f)
			if err != nil || st.Mode&fs.ModeSymlink == 0 {
				winner[name] = f
				continue
			}
			switch {
			case st.Refused:
				set.denied = append(set.denied, f)
			case st.Target == nil:
				// A broken link, or a system that cannot resolve it: the
				// copy from a lower folder, if any, stays in effect.
			case st.Target.Path == "/dev/null":
				delete(winner, name) // masked
			case inUnitDir(st.Target.Path):
				// Alias or link to a unit read from its real location.
			default:
				winner[name] = f // systemctl link: the read follows the link
			}
		}
	}
	names := make([]string, 0, len(winner))
	for n := range winner {
		names = append(names, n)
	}
	custom := func(n string) bool { return strings.HasPrefix(winner[n], "/etc/systemd/system/") }
	// Units written by the administrator come first, so the limit can only
	// ever cut packaged units, and what it cuts is reported.
	sort.Slice(names, func(i, j int) bool {
		if ci, cj := custom(names[i]), custom(names[j]); ci != cj {
			return ci
		}
		return names[i] < names[j]
	})
	if len(names) > maxUnits {
		set.unread = append(set.unread, names[maxUnits:]...)
		names = names[:maxUnits]
	}
	for _, n := range names {
		u := Unit{Name: n, Path: winner[n], Values: map[string][]string{}, Complete: true}
		u.Custom = custom(n)
		if !parseUnitFile(ctx, s, u.Path, u.Values) {
			u.Complete = false
		}
		// As systemd does: drop-ins from every directory are applied in one
		// order sorted by file name, and a same-named file in a higher
		// precedence directory replaces the lower one.
		drop := map[string]string{}
		for _, dir := range unitDirs {
			files, err := s.Glob(dir + "/" + n + ".d/*.conf")
			cut = cut || errors.Is(err, sys.ErrTooMany)
			if errors.Is(err, fs.ErrPermission) {
				u.Complete = false
			}
			for _, d := range files {
				drop[filepath.Base(d)] = d
			}
		}
		names := make([]string, 0, len(drop))
		for b := range drop {
			names = append(names, b)
		}
		sort.Strings(names)
		for _, b := range names {
			u.DropIns = append(u.DropIns, drop[b])
			if !parseUnitFile(ctx, s, drop[b], u.Values) {
				u.Complete = false
			}
		}
		set.units = append(set.units, u)
	}
	// A result built while the caller's context was ending (one check timed
	// out) has units marked incomplete only because their reads were
	// cancelled. Caching it would hand that damage to every later check.
	if ctx.Err() == nil && !cut {
		unitCache.Store(s, set)
	}
	return set
}

// parseUnitFile applies one unit file to vals. An empty assignment (Key=)
// resets a list setting, as systemd does.
func parseUnitFile(ctx context.Context, s sys.System, path string, vals map[string][]string) bool {
	r, err := s.ReadFile(ctx, path)
	if err != nil {
		return false
	}
	section := ""
	lines := strings.Split(strings.ReplaceAll(string(r.Data), "\\\n", " "), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := section + "." + strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if v == "" {
			delete(vals, key)
			continue
		}
		vals[key] = append(vals[key], v)
	}
	return r.Complete
}

// splitEnv splits an Environment= value into assignments, honouring quotes:
// Environment="A=1 2" B=3 gives ["A=1 2", "B=3"].
func splitEnv(s string) []string {
	var out []string
	var cur strings.Builder
	quote := rune(0)
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote = r
		case quote == 0 && (r == ' ' || r == '\t'):
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// UnitsGap describes what the unit view is missing, as evidence lines, or
// returns nil when every unit was read whole. A check that would report
// Pass or Skip from the units must report Incomplete while this is not
// empty. With customOnly, only administrator-written units count: the
// maxUnits limit never cuts those, and a truncated packaged unit does not
// affect a check that judges custom units alone.
func UnitsGap(ctx context.Context, s sys.System, customOnly bool) []string {
	set := loadUnits(ctx, s)
	var partial []string
	for _, u := range set.units {
		if !u.Complete && (u.Custom || !customOnly) {
			partial = append(partial, u.Name)
		}
	}
	var out []string
	if len(set.denied) > 0 {
		out = append(out, "files or folders that the user running the scan may not open: "+strings.Join(set.denied, ", "))
	}
	if len(partial) > 0 {
		out = append(out, fmt.Sprintf("%d unit file(s) or drop-ins were truncated or unreadable: %s", len(partial), listSome(partial)))
	}
	if !customOnly && len(set.unread) > 0 {
		out = append(out, fmt.Sprintf("%d service unit(s) beyond the limit of %d were not read: %s", len(set.unread), maxUnits, listSome(set.unread)))
	}
	return out
}

func listSome(names []string) string {
	if len(names) > 10 {
		return strings.Join(names[:10], ", ") + fmt.Sprintf(" and %d more", len(names)-10)
	}
	return strings.Join(names, ", ")
}
