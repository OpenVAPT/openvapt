package collect

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// DocRoots returns the document root folders configured for the local web
// servers (Apache DocumentRoot, nginx root, LiteSpeed docRoot). These are the
// folders whose files the web server can publish, so files in them deserve
// the same scrutiny as URLs. At most maxDocRoots are returned; DocRootGap says
// how many were left out.
func DocRoots(_ context.Context, s sys.System) []string {
	out := allDocRoots(s)
	return out[:min(len(out), maxDocRoots)]
}

const maxDocRoots = 30

// DocRootGap is "" when DocRoots returns every configured root.
func DocRootGap(_ context.Context, s sys.System) string {
	if n := len(allDocRoots(s)); n > maxDocRoots {
		return fmt.Sprintf("%d of the %d web document roots were not checked: one check stops at %d", n-maxDocRoots, n, maxDocRoots)
	}
	if odd := webConfigOf(s).oddRoots; len(odd) > 0 {
		more := ""
		if len(odd) > 1 {
			more = fmt.Sprintf(" (and %d more like it)", len(odd)-1)
		}
		return "The web document root " + odd[0] + more + " has a variable, is relative or is the whole file system, so its files were not checked"
	}
	return ""
}

// addRoots notes the document roots named in one web server configuration
// file. These are root-owned files, where links are normal (nginx
// sites-enabled), so they are read through links. Files found under the roots
// are read with sys.ReadFileNoFollow by the callers of DocRoots.
func (w *webConfig) addRoots(text string) {
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		fields := strings.Fields(strings.TrimSuffix(t, ";"))
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "documentroot", "root", "docroot":
			p := strings.Trim(fields[1], `"';`)
			if strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "$*") && p != "/" {
				w.roots[filepath.Clean(p)] = true
			} else if p != "" && !slices.Contains(w.oddRoots, p) {
				w.oddRoots = append(w.oddRoots, p)
			}
		}
	}
}

func allDocRoots(s sys.System) []string {
	var out []string
	for p := range webConfigOf(s).roots {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
