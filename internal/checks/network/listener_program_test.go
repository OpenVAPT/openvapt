package network

import (
	"context"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func TestListenerProgramFile(t *testing.T) {
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	sock := func(addr string) string {
		return head + "   0: " + addr + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 71\n"
	}
	const public, local = "00000000:1F90", "0100007F:1F90"
	for _, c := range []struct {
		name, addr, exe string
		edit            func(*sys.Fake)
		status          check.Status
		contains        string
	}{
		{"program on disk", public, "/usr/sbin/nginx", nil, check.Pass, ""},
		{"own program on disk", public, "/opt/app/server", nil, check.Pass, ""},
		{"deleted own program", public, "/opt/app/server (deleted)", nil, check.Fail, "server (process 9) runs from a file that was deleted or replaced: /opt/app/server"},
		{"replaced by an update", public, "/usr/sbin/nginx (deleted)", nil, check.Pass, "HOST-PKG-008"},
		{"memory only", public, "/memfd:x (deleted)", nil, check.Fail, "memory only"},
		{"in /tmp", public, "/tmp/a/x", nil, check.Fail, "shared temporary folder"},
		{"in /dev/shm and deleted", public, "/dev/shm/x (deleted)", nil, check.Fail, "shared temporary folder"},
		{"a folder that only looks like /tmp", public, "/tmpfiles/x", nil, check.Pass, ""},
		{"local port only", local, "/tmp/a/x", nil, check.Pass, "No port"},
		{"kernel socket", public, "/usr/bin/x", func(f *sys.Fake) { delete(f.Links, "/proc/9/fd/3") }, check.Pass, "no program holds tcp 0.0.0.0:8080"},
		{"program of another account", public, "/tmp/x", func(f *sys.Fake) { f.Denied = map[string]bool{"/proc/9/exe": true} }, check.Incomplete, "as root"},
		{"hidden processes", public, "/usr/bin/x", func(f *sys.Fake) { delete(f.Links, "/proc/1/exe") }, check.Incomplete, "hides"},
		{"truncated socket table", public, "/usr/bin/x", func(f *sys.Fake) { f.IncompleteFiles = map[string]bool{"/proc/net/tcp": true} }, check.Incomplete, ""},
	} {
		f := &sys.Fake{
			Files: map[string]string{"/proc/net/tcp": sock(c.addr), "/proc/net/udp": head},
			Links: map[string]string{"/proc/1/exe": "/sbin/init", "/proc/9/exe": c.exe, "/proc/9/fd/3": "socket:[71]"},
		}
		if c.edit != nil {
			c.edit(f)
		}
		r := check.Get("NET-LSN-002").Run(context.Background(), f)[0]
		if text := r.Message + " " + strings.Join(r.Evidence, " "); r.Status != c.status || !strings.Contains(text, c.contains) {
			t.Errorf("%s: got %s %s, want %s with %q", c.name, r.Status, text, c.status, c.contains)
		}
	}
}

// The path of a program that is still on disk is not kept.
func TestTemporaryProgramPathIsNotReported(t *testing.T) {
	r := check.Get("NET-LSN-002").Run(context.Background(), &sys.Fake{
		Files: map[string]string{
			"/proc/net/tcp": "head\n 0: 00000000:1F90 00000000:0000 0A 0:0 00:0 0 0 0 71\n",
			"/proc/net/udp": "head\n",
		},
		Links: map[string]string{"/proc/1/exe": "/sbin/init", "/proc/9/exe": "/tmp/customer-name/x", "/proc/9/fd/3": "socket:[71]"},
	})[0]
	if r.Status != check.Fail || strings.Contains(strings.Join(r.Evidence, " "), "customer-name") {
		t.Errorf("got %s %v", r.Status, r.Evidence)
	}
}
