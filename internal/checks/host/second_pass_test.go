package host

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// M5: the bulky data trees under /usr/lib are not walked, so they cannot
// use up the file limit before the folders that hold SUID helpers.
func TestSUIDInventorySkipsBulkyTrees(t *testing.T) {
	base := func() *sys.Fake {
		f := empty()
		f.Infos["/usr/bin/sudo"] = sys.FileInfo{Path: "/usr/bin/sudo", Mode: fs.ModeSetuid | 0o755}
		f.Infos["/usr/lib/openssh/ssh-keysign"] = sys.FileInfo{Path: "/usr/lib/openssh/ssh-keysign", Mode: fs.ModeSetuid | 0o755}
		return f
	}
	// More files than the limit, all inside pruned trees, sorting before
	// the helper folders: the walk still completes and sees the helper.
	f := base()
	limit := suidWalkCap("/usr/lib")
	for i := 0; i <= limit; i++ {
		p := fmt.Sprintf("/usr/lib/firmware/blob%06d.bin", i)
		f.Infos[p] = sys.FileInfo{Path: p, Mode: 0o644}
	}
	for _, p := range []string{"/usr/lib/modules/6.8.0/kernel/x.ko", "/usr/lib/python3.12/os.py", "/usr/lib/node_modules/npm/index.js", "/usr/lib/locale/C.utf8/LC_CTYPE", "/usr/lib/debug/.build-id/ab/cd.debug"} {
		f.Infos[p] = sys.FileInfo{Path: p, Mode: 0o644}
	}
	r := run(t, "HOST-FS-016", f)
	if r.Status != check.Pass || !strings.Contains(r.Message, "All 2 ") {
		t.Fatalf("bulky trees exhausted the walk: %s %q", r.Status, r.Message)
	}
	if !strings.Contains(strings.Join(r.Evidence, " "), "firmware") {
		t.Errorf("the pass does not say what was left out: %v", r.Evidence)
	}
	// An unknown SUID file elsewhere under /usr/lib is still found.
	f.Infos["/usr/lib/x86_64-linux-gnu/helper"] = sys.FileInfo{Path: "/usr/lib/x86_64-linux-gnu/helper", Mode: fs.ModeSetuid | 0o755}
	if r := run(t, "HOST-FS-016", f); r.Status != check.Fail {
		t.Errorf("unknown SUID file outside the pruned trees: %s", r.Status)
	}
	// The limit hit outside the pruned trees is still Incomplete.
	g := base()
	for i := 0; i <= limit; i++ {
		p := fmt.Sprintf("/usr/lib/x86_64-linux-gnu/lib%06d.so", i)
		g.Infos[p] = sys.FileInfo{Path: p, Mode: 0o644}
	}
	if r := run(t, "HOST-FS-016", g); r.Status != check.Incomplete {
		t.Errorf("file limit reached: want Incomplete, got %s", r.Status)
	}
	// Only /usr/lib is pruned, and only at its top level.
	if suidPrune("/usr/bin") != nil || len(suidPrune("/usr/lib")) != 6 {
		t.Error("prune list is not limited to /usr/lib")
	}
	if !sys.Pruned("/usr/lib/python3.12", suidPrune("/usr/lib")) || sys.Pruned("/usr/lib/x86_64-linux-gnu/python3.12", suidPrune("/usr/lib")) {
		t.Error("prune patterns match the wrong depth")
	}
	if d := check.Get("HOST-FS-016").Detection; !strings.Contains(d, "firmware, modules, python*, node_modules, locale and debug") || !strings.Contains(d, "is not seen by this check") {
		t.Error("HOST-FS-016 does not state what it skips")
	}
}

// A truncated or unread unit list is Incomplete, never Pass or Skip.
func TestUnitChecksIncompleteOnPartialUnits(t *testing.T) {
	const custom = "/etc/systemd/system/app.service"
	mk := func() *sys.Fake {
		f := empty()
		f.Files[custom] = "[Service]\nExecStart=/opt/app/run\nUser=app\nNoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\nProtectHome=yes\n"
		f.Infos[custom] = sys.FileInfo{Path: custom, Mode: 0o644}
		f.Files["/usr/lib/systemd/system/pkg.service"] = "[Service]\nExecStart=/usr/bin/pkg\n"
		f.Infos["/usr/lib/systemd/system/pkg.service"] = sys.FileInfo{Path: "/usr/lib/systemd/system/pkg.service", Mode: 0o644}
		return f
	}
	for _, id := range []string{"HOST-SYSD-001", "HOST-SYSD-003", "HOST-SYSD-004", "HOST-SYSD-005"} {
		if r := run(t, id, mk()); r.Status != check.Pass {
			t.Errorf("%s whole units: want Pass, got %s %q", id, r.Status, r.Message)
		}
	}
	// A truncated packaged unit: checks over every unit are Incomplete,
	// checks over custom units alone are not affected.
	f := mk()
	f.IncompleteFiles["/usr/lib/systemd/system/pkg.service"] = true
	for _, id := range []string{"HOST-SYSD-003", "HOST-SYSD-004", "HOST-SYSD-005"} {
		if r := run(t, id, f); r.Status != check.Incomplete || !strings.Contains(strings.Join(r.Evidence, " "), "pkg.service") {
			t.Errorf("%s truncated packaged unit: want Incomplete naming it, got %s %v", id, r.Status, r.Evidence)
		}
	}
	if r := run(t, "HOST-SYSD-001", f); r.Status != check.Pass {
		t.Errorf("HOST-SYSD-001 judges custom units only: got %s", r.Status)
	}
	// A truncated custom unit affects them all.
	f = mk()
	f.IncompleteFiles[custom] = true
	for _, id := range []string{"HOST-SYSD-001", "HOST-SYSD-002", "HOST-SYSD-005"} {
		if r := run(t, id, f); r.Status == check.Pass || r.Status == check.Skip {
			t.Errorf("%s truncated custom unit: got %s", id, r.Status)
		}
	}
	// More units than one scan reads.
	f = mk()
	for i := 0; i < 420; i++ {
		p := fmt.Sprintf("/usr/lib/systemd/system/u%04d.service", i)
		f.Files[p] = "[Service]\nExecStart=/usr/bin/x\n"
		f.Infos[p] = sys.FileInfo{Path: p, Mode: 0o644}
	}
	if r := run(t, "HOST-SYSD-005", f); r.Status != check.Incomplete || !strings.Contains(strings.Join(r.Evidence, " "), "beyond the limit") {
		t.Errorf("unread units: want Incomplete, got %s %v", r.Status, r.Evidence)
	}
	// A real finding is never softened.
	f = mk()
	f.IncompleteFiles["/usr/lib/systemd/system/pkg.service"] = true
	f.Files[custom] = "[Service]\nExecStart=/opt/app/run\nEnvironment=DB_PASSWORD=x\n"
	if r := run(t, "HOST-SYSD-005", f); r.Status != check.Fail {
		t.Errorf("a finding with a partial unit list must stay Fail: %s", r.Status)
	}
}

func TestFedoraEOLRows(t *testing.T) {
	if eol["fedora 43"] != "2026-12-01" || eol["fedora 44"] != "2027-06-02" {
		t.Errorf("Fedora rows: 43=%s 44=%s", eol["fedora 43"], eol["fedora 44"])
	}
	if _, ok := eol["fedora 45"]; ok {
		t.Error("Fedora 45 was added without a date read from a Fedora page")
	}
}
