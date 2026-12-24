package engine

import (
	"io/fs"
	"maps"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/sys"
)

func TestHybrid(t *testing.T) {
	weak := lab.Vulnerable()
	set := map[string]bool{}
	for p := range weak.Files {
		set[p] = true
	}
	for p := range weak.Infos {
		set[p] = true
	}
	var names []string
	for p := range set {
		if !strings.HasPrefix(p, "/proc/") && !strings.HasPrefix(p, "/sys/") && strings.HasPrefix(p, "/") {
			names = append(names, p)
		}
	}
	sort.Strings(names)
	run := func(c *check.Check, s sys.System) (pass, fail, other bool) {
		for _, r := range c.Run(t.Context(), s) {
			switch r.Status {
			case check.Pass:
				pass = true
			case check.Fail:
				fail = true
			case check.Skip:
			default:
				other = true
			}
		}
		return
	}
	hfail := map[string]bool{}
	h := lab.Hardened()
	for _, c := range check.All() {
		_, f, o := run(c, h)
		hfail[c.ID] = f || o
	}
	n := 0
	for _, p := range names {
		mk := func() *sys.Fake {
			f := lab.Hardened()
			f.Files = maps.Clone(f.Files)
			f.Infos = maps.Clone(f.Infos)
			if v, ok := weak.Files[p]; ok {
				f.Files[p] = v
			}
			if v, ok := weak.Infos[p]; ok {
				f.Infos[p] = v
			} else if weak.Files[p] != "" {
				delete(f.Infos, p)
			}
			return f
		}
		b := mk()
		for _, c := range check.All() {
			if hfail[c.ID] {
				continue
			}
			if _, f, _ := run(c, b); !f {
				continue
			}
			n++
			_, isFile := weak.Files[p]
			if isFile {
				if ps, f, o := run(c, &denying{Fake: b, file: p}); ps && !f && !o {
					t.Errorf("FILE %s %s", c.ID, p)
				}
			}
			if d := path.Dir(p); d != "/" {
				if ps, f, o := run(c, &denying{Fake: b, folder: d}); ps && !f && !o {
					t.Errorf("DIR %s %s", c.ID, p)
				}
			}
		}
	}
	t.Log("cases", n)
	_ = fs.ErrPermission
}
