package collect

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

const svc = "[Service]\nExecStart=/usr/bin/app\n"

func unitNames(us []Unit) map[string]Unit {
	m := map[string]Unit{}
	for _, u := range us {
		m[u.Name] = u
	}
	return m
}

func link(path, target string) sys.FileInfo {
	fi := sys.FileInfo{Path: path, Mode: fs.ModeSymlink | 0o777}
	if target != "" {
		fi.Target = &sys.FileInfo{Path: target, Mode: 0o644}
	}
	return fi
}

// Coordinator item 3: linked units are read, masked units are dropped, and
// aliases are not read twice.
func TestUnitsFollowLinksAndHonourMasks(t *testing.T) {
	f := &sys.Fake{
		Files: map[string]string{
			"/opt/app/linked.service":                svc + "User=root\n",
			"/usr/lib/systemd/system/masked.service": svc,
			"/usr/lib/systemd/system/real.service":   svc,
			"/usr/lib/systemd/system/kept.service":   svc,
			"/etc/systemd/system/own.service":        svc,
		},
		Infos: map[string]sys.FileInfo{},
	}
	for p, target := range map[string]string{
		"/etc/systemd/system/linked.service": "/opt/app/linked.service",
		"/etc/systemd/system/masked.service": "/dev/null",
		"/etc/systemd/system/alias.service":  "/usr/lib/systemd/system/real.service",
		"/etc/systemd/system/kept.service":   "", // broken link
	} {
		f.Infos[p] = link(p, target)
	}
	// The Fake globs over Files only, so list the links as well.
	g := &globFake{Fake: f, extra: []string{"/etc/systemd/system/linked.service", "/etc/systemd/system/masked.service", "/etc/systemd/system/alias.service", "/etc/systemd/system/kept.service"}}
	got := unitNames(Units(context.Background(), g))
	if u, ok := got["linked.service"]; !ok || !u.Custom || !u.Complete || u.Get("service.user") != "root" || u.Path != "/etc/systemd/system/linked.service" {
		t.Errorf("a unit linked with systemctl link must be read through the link: %+v", u)
	}
	if _, ok := got["masked.service"]; ok {
		t.Error("a unit masked by a /dev/null link must be dropped, not read from the packaged copy")
	}
	if _, ok := got["alias.service"]; ok {
		t.Error("an alias link into a unit folder must not become a second unit")
	}
	if u, ok := got["kept.service"]; !ok || u.Path != "/usr/lib/systemd/system/kept.service" {
		t.Errorf("a broken link leaves the packaged unit in effect: %+v", u)
	}
	for _, n := range []string{"real.service", "own.service"} {
		if _, ok := got[n]; !ok {
			t.Errorf("%s missing", n)
		}
	}
}

// globFake lists extra paths that exist only as Infos (symbolic links).
type globFake struct {
	*sys.Fake
	extra []string
}

func (g *globFake) Glob(pattern string) ([]string, error) {
	out, _ := g.Fake.Glob(pattern)
	for _, p := range g.extra {
		if ok, _ := filepath.Match(pattern, p); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// Coordinator item 3: the limit cuts packaged units only, after every unit
// from /etc, and says what it left unread.
func TestUnitsLimitKeepsCustomUnitsAndReportsUnread(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{"/etc/systemd/system/zz-custom.service": svc}}
	for i := 0; i < maxUnits+25; i++ {
		f.Files[fmt.Sprintf("/usr/lib/systemd/system/pkg%04d.service", i)] = svc
	}
	us := Units(context.Background(), f)
	if len(us) != maxUnits {
		t.Fatalf("read %d units, want %d", len(us), maxUnits)
	}
	if us[0].Name != "zz-custom.service" || !us[0].Custom {
		t.Errorf("the custom unit, last in the alphabet, must be read first: %s", us[0].Name)
	}
	if unread := loadUnits(context.Background(), f).unread; len(unread) != 26 {
		t.Errorf("want 26 unread packaged units reported, got %d", len(unread))
	}
	small := &sys.Fake{Files: map[string]string{"/etc/systemd/system/a.service": svc}}
	if unread := loadUnits(context.Background(), small).unread; len(unread) != 0 {
		t.Errorf("nothing is unread on a small machine: %v", unread)
	}
}

// m9: a unit list built under a cancelled context is not cached, so one
// timed-out check cannot mark every unit incomplete for the rest.
func TestUnitsBuiltUnderCancelledContextAreNotCached(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{"/etc/systemd/system/a.service": svc}}
	dead, cancel := context.WithCancel(context.Background())
	cancel()
	first := Units(dead, f)
	if len(first) != 1 || first[0].Complete {
		t.Fatalf("under a cancelled context the read fails: %+v", first)
	}
	second := Units(context.Background(), f)
	if len(second) != 1 || !second[0].Complete || second[0].Get("service.execstart") != "/usr/bin/app" {
		t.Fatalf("the next caller must get a fresh, complete result: %+v", second)
	}
	// And the good result is cached: a later cancelled caller still sees it.
	if third := Units(dead, f); len(third) != 1 || !third[0].Complete {
		t.Fatalf("a complete result stays cached: %+v", third)
	}
}
