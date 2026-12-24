package engine

import (
	"context"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/sys"
)

// denying is a system on which the user running the scan may not open one file
// or folder, as in a scan without root.
type denying struct {
	*sys.Fake
	file   string // may not be read
	folder string // may not be listed or entered
	user   bool   // an ordinary user: what only root may open is closed as well
}

// rootOnly are folders that an ordinary user cannot look into on common systems.
var rootOnly = []string{"/root/", "/etc/audit/", "/etc/polkit-1/rules.d/", "/etc/ssl/private/", "/etc/sudoers.d/",
	"/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/lib/docker/", "/var/lib/mysql/", "/var/log/audit/", "/var/spool/cron/crontabs/"}

func (d *denying) under(p string) bool {
	if d.user && (strings.HasPrefix(p, "/home/") && strings.Count(p, "/") > 2 ||
		slices.ContainsFunc(rootOnly, func(f string) bool { return strings.HasPrefix(p, f) })) {
		return true
	}
	return d.folder != "" && strings.HasPrefix(p, d.folder+"/")
}

func (d *denying) closed(p string) bool {
	if p == d.file || d.under(p) {
		return true
	}
	if !d.user {
		return false
	}
	st, known := d.Fake.Infos[p]
	return known && !st.IsDir && st.Mode.Perm()&0o004 == 0 || slices.Contains([]string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers"}, p)
}

func (d *denying) ReadFile(ctx context.Context, p string) (sys.ReadResult, error) {
	if d.closed(p) {
		return sys.ReadResult{}, fs.ErrPermission
	}
	return d.Fake.ReadFile(ctx, p)
}

func (d *denying) ReadFileNoFollow(ctx context.Context, p string) (sys.ReadResult, error) {
	if d.closed(p) {
		return sys.ReadResult{}, fs.ErrPermission
	}
	return d.Fake.ReadFileNoFollow(ctx, p)
}

func (d *denying) Stat(p string) (sys.FileInfo, error) {
	if d.under(p) {
		return sys.FileInfo{}, fs.ErrPermission
	}
	st, err := d.Fake.Stat(p)
	if err != nil && p == d.folder { // a folder the lab knows only by the files in it
		return sys.FileInfo{Path: p, IsDir: true, Mode: fs.ModeDir | 0o700}, nil
	}
	if st.Target != nil && d.under(st.Target.Path) {
		st.Target, st.Refused = nil, true
	}
	return st, err
}

func (d *denying) Glob(pattern string) ([]string, error) {
	all, err := d.Fake.Glob(pattern)
	var out []string
	for _, p := range all {
		if !d.under(p) {
			out = append(out, p)
		}
	}
	if len(out) < len(all) {
		err = fs.ErrPermission
	}
	return out, err
}

func (d *denying) Walk(ctx context.Context, root string, n int) (sys.WalkResult, error) {
	return d.WalkPrune(ctx, root, n, nil)
}

func (d *denying) WalkPrune(ctx context.Context, root string, n int, prune []string) (sys.WalkResult, error) {
	w, err := d.Fake.WalkPrune(ctx, root, n, prune)
	var files []sys.FileInfo
	for _, f := range w.Files {
		if !d.under(f.Path) {
			files = append(files, f)
		}
	}
	if len(files) < len(w.Files) {
		w.Files, w.Complete = files, false
	}
	return w, err
}

// outcome runs one check and says which kinds of result it gave. other is any
// result that is neither Pass, Fail nor Skip.
func outcome(t *testing.T, c *check.Check, s sys.System) (pass, fail, other bool) {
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
	return pass, fail, other
}

// labPaths returns the files of a lab outside /proc and /sys, sorted.
func labPaths(f *sys.Fake) []string {
	set := map[string]bool{}
	for p := range f.Files {
		set[p] = true
	}
	for p := range f.Infos {
		set[p] = true
	}
	maps.DeleteFunc(set, func(p string, _ bool) bool {
		return !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") ||
			p == collect.LabSnapshotPath // no file of a real server
	})
	return slices.Sorted(maps.Keys(set))
}

// A file or folder that the scan may not open never turns a finding into a
// Pass: the check says Incomplete, or Skipped when it saw nothing at all.
func TestDeniedPathNeverPasses(t *testing.T) {
	t.Parallel()
	base := lab.Vulnerable()
	var failing []*check.Check
	for _, c := range check.All() {
		if _, fail, _ := outcome(t, c, base); fail {
			failing = append(failing, c)
		}
	}
	try := func(d *denying, what string) {
		for _, c := range failing {
			if pass, fail, other := outcome(t, c, d); pass && !fail && !other {
				t.Errorf("%s passes when %s may not be opened", c.ID, what)
			}
		}
	}
	folders := map[string]bool{}
	for _, p := range labPaths(base) {
		if _, ok := base.Files[p]; ok {
			try(&denying{Fake: base, file: p}, p)
		}
		if d := path.Dir(p); d != "/" && !folders[d] {
			folders[d] = true
			try(&denying{Fake: base, folder: d}, d)
		}
	}
	try(&denying{Fake: base, user: true}, "what only root may open")
}

// The same with one weak file at a time on the hardened lab, where nothing
// else is wrong that could hide a Pass.
func TestDeniedWeakFileNeverPasses(t *testing.T) {
	t.Parallel()
	weak := lab.Vulnerable()
	var clean []*check.Check
	hardened := lab.Hardened()
	for _, c := range check.All() {
		if _, fail, other := outcome(t, c, hardened); !fail && !other {
			clean = append(clean, c)
		}
	}
	cases := 0
	for _, p := range labPaths(weak) {
		text, isFile := weak.Files[p]
		info, hasInfo := weak.Infos[p]
		one := lab.Hardened()
		if isFile {
			one.Files[p] = text
			delete(one.Infos, p)
		}
		if hasInfo {
			one.Infos[p] = info
		}
		for _, c := range clean {
			if _, fail, _ := outcome(t, c, one); !fail {
				continue
			}
			cases++
			for _, d := range []*denying{{Fake: one, file: p}, {Fake: one, folder: path.Dir(p)}} {
				if d.file != "" && !isFile || d.folder == "/" {
					continue
				}
				if pass, fail, other := outcome(t, c, d); pass && !fail && !other {
					t.Errorf("%s passes when the weak %s may not be opened (folder %q)", c.ID, p, d.folder)
				}
			}
		}
	}
	if cases < 100 {
		t.Errorf("only %d weak files made a check fail; this test is not looking at enough", cases)
	}
}

// A setting in a file or folder that may not be opened is not a missing one.
func TestClosedPathIsNoFinding(t *testing.T) {
	t.Parallel()
	base := lab.Hardened()
	var clean []*check.Check
	for _, c := range check.All() {
		if _, fail, _ := outcome(t, c, base); !fail {
			clean = append(clean, c)
		}
	}
	try := func(d *denying, what string) {
		for _, c := range clean {
			if _, fail, _ := outcome(t, c, d); fail {
				t.Errorf("%s fails only because %s may not be opened", c.ID, what)
			}
		}
	}
	folders := map[string]bool{}
	for _, p := range labPaths(base) {
		if _, ok := base.Files[p]; ok {
			try(&denying{Fake: base, file: p}, p)
		}
		if d := path.Dir(p); d != "/" && !folders[d] {
			folders[d] = true
			try(&denying{Fake: base, folder: d}, d)
		}
	}
}

// What an ordinary user cannot see is not a finding either.
func TestOrdinaryUserSeesNoFalseFailure(t *testing.T) {
	hardened := lab.Hardened()
	// As on many cloud images: the first account is in lxd, and a rule in
	// sudoers.d gives it everything already.
	hardened.Files["/etc/group"] += "lxd:x:990:ubuntu\n"
	hardened.Files["/etc/sudoers.d/90-cloud-init-users"] = "ubuntu ALL=(ALL) NOPASSWD:ALL\n"
	for _, c := range check.All() {
		if _, fail, _ := outcome(t, c, hardened); fail {
			if c.ID == "HOST-USR-011" {
				t.Error("the sudo rule of the cloud account is not counted")
			}
			continue
		}
		if _, fail, _ := outcome(t, c, &denying{Fake: hardened, user: true}); fail {
			t.Errorf("%s fails on the hardened lab only because the scan is not run as root", c.ID)
		}
	}
}
