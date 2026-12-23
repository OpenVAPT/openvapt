package collect

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

const mapsHead = "55d000000000-55d000100000 r-xp 00000000 08:01 1    /usr/sbin/x\n"

func TestStaleFilesCountsProgramCodeOnly(t *testing.T) {
	for line, want := range map[string]string{
		"7f00-7f01 r-xp 00000000 08:01 2   /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)": "/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"7f00-7f01 r-xp 00000000 08:01 2 /usr/bin/a b (deleted)":                            "/usr/bin/a b",
		"7f00-7f01 --xp 00000000 08:01 2 /lib64/ld-2.17.so (deleted)":                       "/lib64/ld-2.17.so",
		"7f00-7f01 r-xp 00000000 08:01 2 /usr/lib64/libz.so;5f3a (deleted)":                 "/usr/lib64/libz.so;5f3a",
		// Not program code from a package.
		"7f00-7f01 r--p 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)": "",
		"7f00-7f01 r-xp 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/libssl.so.3":           "",
		"7f00-7f01 rwxs 00000000 00:01 9 /memfd:doublemapper (deleted)":                   "",
		"7f00-7f01 rwxs 00000000 00:01 9 /dev/shm/usr/lib/x (deleted)":                    "",
		"7f00-7f01 rwxs 00000000 00:01 9 /SYSV00000000 (deleted)":                         "",
		"7f00-7f01 rwxs 00000000 00:01 9 /dev/zero (deleted)":                             "",
		"7f00-7f01 r-xp 00000000 08:01 9 /tmp/jna123.tmp (deleted)":                       "",
		"7f00-7f01 r-xp 00000000 08:01 9 /home/a/usr/lib/x.so (deleted)":                  "",
		"7f00-7f01 rwxp 00000000 00:00 0 [anon:x y] (deleted)":                            "",
		"7f00-7f01 r-xp 00000000 00:00 0":                                                 "", " (deleted)": "", "x (deleted)": "", "a b c d e f (deleted)": "", "": "",
	} {
		if got := strings.Join(staleFiles(mapsHead+line+"\n"+line), " | "); got != want {
			t.Errorf("staleFiles(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestStaleProcessesGaps(t *testing.T) {
	stale := "7f00-7f01 r-xp 00000000 08:01 2 /usr/lib/libssl.so.3 (deleted)\n"
	base := func() *sys.Fake {
		return &sys.Fake{
			Links: map[string]string{"/proc/1/exe": "/usr/lib/systemd/systemd", "/proc/20/exe": "/usr/sbin/nginx"},
			Files: map[string]string{"/proc/1/maps": mapsHead, "/proc/20/maps": mapsHead},
		}
	}
	for _, c := range []struct {
		name  string
		edit  func(*sys.Fake)
		stale int
		seen  int
		gap   string
	}{
		{"all read", func(*sys.Fake) {}, 0, 2, ""},
		{"stale", func(f *sys.Fake) { f.Files["/proc/20/maps"] += stale }, 1, 2, ""},
		{"program of another account", func(f *sys.Fake) { f.Denied = map[string]bool{"/proc/20/exe": true} }, 0, 1, "1 process(es)"},
		{"unreadable maps", func(f *sys.Fake) { f.Denied = map[string]bool{"/proc/20/maps": true} }, 0, 1, "1 process(es)"},
		{"empty maps", func(f *sys.Fake) { f.Files["/proc/20/maps"] = "" }, 0, 1, "1 process(es)"},
		{"truncated maps", func(f *sys.Fake) { f.IncompleteFiles = map[string]bool{"/proc/20/maps": true} }, 0, 1, "1 process(es)"},
		{"truncated maps with a finding", func(f *sys.Fake) {
			f.IncompleteFiles = map[string]bool{"/proc/20/maps": true}
			f.Files["/proc/20/maps"] = stale
		}, 1, 1, "1 process(es)"},
		{"hidden processes", func(f *sys.Fake) { delete(f.Links, "/proc/1/exe") }, 0, 1, "hides"},
		{"no processes", func(f *sys.Fake) { f.Links = nil }, 0, 0, "hides"},
	} {
		f := base()
		c.edit(f)
		got, seen, gap := StaleProcesses(context.Background(), f)
		if len(got) != c.stale || seen != c.seen || (c.gap == "") != (gap == "") || !strings.Contains(gap, c.gap) {
			t.Errorf("%s: %d stale, %d seen, gap %q", c.name, len(got), seen, gap)
		}
	}
}

// endingFake is a system on which process 20 ends while it is looked at.
type endingFake struct {
	*sys.Fake
	looks int
}

func (e *endingFake) Readlink(p string) (string, error) {
	if p == "/proc/20/exe" {
		if e.looks++; e.looks > 1 {
			delete(e.Links, p)
		}
	}
	return e.Fake.Readlink(p)
}

func TestProcessThatEndsIsNoGap(t *testing.T) {
	e := &endingFake{Fake: &sys.Fake{
		Links: map[string]string{"/proc/1/exe": "/sbin/init", "/proc/20/exe": "/usr/bin/true"},
		Files: map[string]string{"/proc/1/maps": mapsHead},
	}}
	if _, seen, gap := StaleProcesses(context.Background(), e); seen != 1 || gap != "" {
		t.Errorf("seen %d, gap %q; want 1 and none", seen, gap)
	}
}

func TestProcessLimits(t *testing.T) {
	f := &sys.Fake{Links: map[string]string{}, Files: map[string]string{}}
	for i := 1; i <= 5; i++ {
		f.Links[fmt.Sprintf("/proc/%d/exe", i)] = "/usr/bin/x"
		f.Links[fmt.Sprintf("/proc/%d/fd/3", i)] = "socket:[7]"
		f.Files[fmt.Sprintf("/proc/%d/maps", i)] = mapsHead
	}
	defer func(p, o int) { maxProcesses, maxOpenFiles = p, o }(maxProcesses, maxOpenFiles)
	maxProcesses = 3
	if _, seen, gap := StaleProcesses(context.Background(), f); seen != 3 || !strings.Contains(gap, "limit") {
		t.Errorf("process limit: seen %d, gap %q", seen, gap)
	}
	maxProcesses, maxOpenFiles = 100, 2
	if _, gap := SocketOwners(context.Background(), f); !strings.Contains(gap, "limit") {
		t.Errorf("open file limit: gap %q", gap)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, gap := StaleProcesses(ctx, f); !strings.Contains(gap, "limit") {
		t.Errorf("cancelled scan: gap %q", gap)
	}
}

func TestSocketOwners(t *testing.T) {
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	sock := func(inode string) string {
		return "   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0000000000000000 100 0 0 10 0\n"
	}
	f := &sys.Fake{
		Files: map[string]string{"/proc/net/tcp": head + sock("71") + sock("72"), "/proc/net/udp": head + strings.Replace(strings.Replace(sock("0"), " 0A ", " 07 ", 1), ":0050", ":0801", 1)},
		Links: map[string]string{
			"/proc/1/exe": "/usr/lib/systemd/systemd", "/proc/1/fd/9": "socket:[71]",
			"/proc/9/exe": "/usr/sbin/nginx", "/proc/9/fd/3": "socket:[71]", "/proc/9/fd/4": "/var/log/nginx/access.log", "/proc/9/fd/5": "anon_inode:[eventpoll]",
			"/proc/10/exe": "/usr/sbin/nginx;5f3a2b1c (deleted)", "/proc/10/fd/3": "socket:[72]",
		},
	}
	ls, err := Listeners(f)
	if err != nil || len(ls) != 2 {
		t.Fatalf("listeners: %v %v", ls, err)
	}
	owners, gap := SocketOwners(context.Background(), f)
	var got []string
	for _, p := range ls[0].Owners(owners) {
		got = append(got, fmt.Sprintf("%d %s %v", p.PID, p.Name(), p.Deleted))
	}
	// Workers that share a port are all named, and process 1 comes last.
	if want := "9 nginx false, 1 systemd false, 10 nginx true"; strings.Join(got, ", ") != want || gap != "" {
		t.Errorf("owners = %q (gap %q), want %q", strings.Join(got, ", "), gap, want)
	}
	if ps := ls[1].Owners(owners); len(ps) != 0 {
		t.Errorf("a socket of the kernel (inode 0) has owners: %v", ps)
	}
	denied := &sys.Fake{Files: f.Files, Links: f.Links, Denied: map[string]bool{"/proc/9/fd/3": true}}
	late, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{late, context.Background(), context.Background()} {
		if _, gap := SocketOwners(ctx, denied); gap == "" || ctx != late && strings.Contains(gap, "limit") {
			t.Errorf("an unreadable descriptor leaves the gap %q", gap)
		}
	}
	if n := (Process{Exe: "/memfd:runc_cloned:/proc/self/exe"}).Name(); n != "runc_cloned" {
		t.Errorf("memory-only program is called %q", n)
	}
}
