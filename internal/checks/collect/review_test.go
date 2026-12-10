package collect

import (
	"context"
	"reflect"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

func TestSSHSeconds(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		ok   bool
	}{{"0", 0, true}, {"30", 30, true}, {"2m", 120, true}, {"1h30m", 5400, true}, {"1d", 86400, true}, {"1w", 604800, true}, {"", 0, false}, {"abc", 0, false}, {"5x", 0, false}} {
		if got, ok := SSHSeconds(tc.in); ok != tc.ok || ok && got != tc.want {
			t.Errorf("SSHSeconds(%q) = %d, %v; want %d, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// LoginGraceTime 0 means no limit, so it is the most dangerous value, and
// DisableForwarding no is more dangerous than yes.
func TestSSHDangerRanking(t *testing.T) {
	if sshDanger("logingracetime", "0") <= sshDanger("logingracetime", "2m") {
		t.Error("logingracetime 0 should rank above 2m")
	}
	if sshDanger("logingracetime", "2m") <= sshDanger("logingracetime", "30") {
		t.Error("logingracetime 2m (120 s) should rank above 30")
	}
	if sshDanger("disableforwarding", "no") <= sshDanger("disableforwarding", "yes") {
		t.Error("disableforwarding no should rank above yes")
	}
	if SSHDangerous("disableforwarding", "no") {
		t.Error("disableforwarding must not be merged as a dangerous Match value")
	}
}

// A Match block inside an included file ends with that file (servconf.c
// restores the active state after each include).
func TestSSHMatchEndsWithIncludedFile(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{
		"/etc/ssh/sshd_config":                "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nPermitRootLogin no\n",
		"/etc/ssh/sshd_config.d/10-sftp.conf": "Match User backup\nX11Forwarding yes\n",
	}}
	cfg, ok := SSHD(context.Background(), f)
	if !ok {
		t.Fatal("config not read")
	}
	if cfg["passwordauthentication"] != "no" || cfg["permitrootlogin"] != "no" {
		t.Errorf("lines after the Include must be global, got %v", cfg)
	}
	if cfg["x11forwarding"] == "yes" {
		t.Errorf("a Match value must not become global, got %v", cfg)
	}
}

func TestLastAndDropIns(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{
		"/etc/x.d/50-a.conf":     "minlen = 8\n",
		"/usr/lib/x.d/50-a.conf": "minlen = 20\n",
		"/usr/lib/x.d/90-z.conf": "minlen = 14\n",
		"/run/x.d/10-b.conf":     "minlen = 6\n",
		"/etc/x.d/readme.txt":    "minlen = 1\n",
	}}
	got := DropIns(f, "/etc/x.d", "/run/x.d", "/usr/lib/x.d")
	want := []string{"/run/x.d/10-b.conf", "/etc/x.d/50-a.conf", "/usr/lib/x.d/90-z.conf"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DropIns = %v, want %v", got, want)
	}
	var files []ConfigFile
	for _, p := range got {
		files = append(files, ReadConfigs(context.Background(), f, p)...)
	}
	if v, p, ok := Last(files, "minlen"); !ok || v != "14" || p != "/usr/lib/x.d/90-z.conf" {
		t.Errorf("Last = %q from %q (%v), want 14 from 90-z.conf", v, p, ok)
	}
	if v, _, _ := First(files, "minlen"); v != "6" {
		t.Errorf("First = %q, want 6", v)
	}
	if _, _, ok := Last(files, "absent"); ok {
		t.Error("Last found a key that is not set")
	}
}
