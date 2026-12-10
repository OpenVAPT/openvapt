package network

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func day(n float64) time.Duration { return time.Duration(n * 24 * float64(time.Hour)) }

// The expiry warning is one third of the lifetime, at most 21 days.
func TestCertExpiryWindow(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		total, want float64
	}{{398, 21}, {90, 21}, {63, 21}, {47, 47.0 / 3}, {6, 2}} {
		if got := certExpiryWindow(now, now.Add(day(c.total))); (got - day(c.want)).Abs() > time.Second {
			t.Errorf("%v day certificate: window %v", c.total, got)
		}
	}
	if got := certExpiryWindow(time.Time{}, now); got != day(21) {
		t.Errorf("unknown start date: %v", got)
	}
	for _, c := range []struct {
		name        string
		total, left float64
		want        check.Status
	}{
		{"6 day certificate, 4 days left", 6, 4, check.Pass},
		{"6 day certificate, 1 day left", 6, 1, check.Fail},
		{"47 day certificate, 20 days left", 47, 20, check.Pass},
		{"47 day certificate, 10 days left", 47, 10, check.Fail},
		{"90 day certificate, 25 days left", 90, 25, check.Pass},
		{"90 day certificate, 20 days left", 90, 20, check.Fail},
		{"398 day certificate, 20 days left", 398, 20, check.Fail},
		{"expired", 90, -1, check.Fail},
	} {
		f := fakeSockets(procTCP([2]string{"00000000", "01BB"}))
		end := now.Add(day(c.left))
		f.TLSResp = map[string]sys.TLSInfo{"443/localhost/1.3": {Version: tls.VersionTLS13, NotBefore: end.Add(-day(c.total)), NotAfter: end}}
		if got, ev := worst(t, "NET-TLS-002", f); got != c.want {
			t.Errorf("%s: got %s, want %s\n%s", c.name, got, c.want, ev)
		}
	}
	// No start date: the 21 day rule.
	f := fakeSockets(procTCP([2]string{"00000000", "01BB"}))
	f.TLSResp = map[string]sys.TLSInfo{"443/localhost/1.3": {Version: tls.VersionTLS13, NotAfter: now.Add(day(10))}}
	if got, _ := worst(t, "NET-TLS-002", f); got != check.Fail {
		t.Errorf("unknown start date with 10 days left: %s", got)
	}
	if d := check.Get("NET-TLS-002").Detection; !strings.Contains(d, "one third") || !strings.Contains(d, "21 days") {
		t.Error("NET-TLS-002 does not state its rule")
	}
}

func TestPostQuantumHybridCheck(t *testing.T) {
	c := check.Get("NET-TLS-008")
	if c == nil || c.Severity != check.Info {
		t.Fatalf("NET-TLS-008 missing or not informational: %+v", c)
	}
	socks := func() *sys.Fake { return fakeSockets(procTCP([2]string{"00000000", "01BB"})) }
	// No TLS on the port, and TLS 1.2 only: skipped.
	if got, ev := worst(t, "NET-TLS-008", socks()); got != check.Skip {
		t.Errorf("no TLS: got %s\n%s", got, ev)
	}
	f := socks()
	f.TLSResp = map[string]sys.TLSInfo{"443/localhost/1.3": {Version: tls.VersionTLS12}}
	if got, ev := worst(t, "NET-TLS-008", f); got != check.Skip || !strings.Contains(ev, "NET-TLS-007") {
		t.Errorf("TLS 1.2 only: got %s\n%s", got, ev)
	}
	// TLS 1.3 without the hybrid group is reported; with it, it passes.
	f = socks()
	f.TLSResp = map[string]sys.TLSInfo{"443/localhost/1.3": {Version: tls.VersionTLS13}}
	if got, ev := worst(t, "NET-TLS-008", f); got != check.Fail {
		t.Errorf("no hybrid group: got %s\n%s", got, ev)
	}
	f.TLSGroupResp = map[string]sys.TLSInfo{"443/localhost/4588": {Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}}
	if got, ev := worst(t, "NET-TLS-008", f); got != check.Pass || !strings.Contains(ev, "X25519MLKEM768") {
		t.Errorf("hybrid group: got %s\n%s", got, ev)
	}
	if uint16(tls.X25519MLKEM768) != 4588 {
		t.Error("code point changed")
	}
	if !probeInconclusive(errors.New("read tcp 127.0.0.1:1->127.0.0.1:443: i/o timeout")) || probeInconclusive(errors.New("remote error: tls: handshake failure")) {
		t.Error("timeout and alert are not told apart")
	}
}

// An https site on a port of its own is probed on that port with its name.
func TestTLSTargetsFollowConfiguredPort(t *testing.T) {
	f := fakeSockets(procTCP([2]string{"00000000", "20FB"})) // 8443
	f.Files["/etc/nginx/conf.d/shop.conf"] = "server {\n listen 8443 ssl;\n server_name shop.example.test;\n}\n"
	now := time.Now()
	f.TLSResp = map[string]sys.TLSInfo{"8443/shop.example.test/1.3": {Version: tls.VersionTLS13, NotBefore: now.Add(-day(10)), NotAfter: now.Add(day(80)), SelfSigned: true}}
	got := tlsTargets(f)
	if len(got) != 1 || got[0] != [2]string{"8443", "shop.example.test"} {
		t.Fatalf("targets: %v", got)
	}
	rs := check.Get("NET-TLS-003").Run(context.Background(), f)
	if len(rs) != 1 || rs[0].Status != check.Fail || rs[0].Target != "shop.example.test on port 8443" {
		t.Errorf("self-signed certificate on 8443: %+v", rs)
	}
}

func TestLegacyProtocolDetectionStatesItsLimits(t *testing.T) {
	d := check.Get("NET-TLS-001").Detection
	for _, want := range []string{"3DES", "RSA key exchange", "Export-grade, NULL and anonymous", "cannot be offered"} {
		if !strings.Contains(d, want) {
			t.Errorf("NET-TLS-001 Detection lacks %q", want)
		}
	}
}

// A truncated package database that names no database server leaves the
// flavour unknown for a stated reason; it is never read as "not installed".
func TestMySQLFlavorHonoursTruncatedPackageDatabase(t *testing.T) {
	ctx := context.Background()
	status := "Package: bash\nStatus: install ok installed\nVersion: 5.2\n\nPackage: mysql-server-8.0\nStatus: install ok installed\nVersion: 8.0.36\n"
	whole := &sys.Fake{Files: map[string]string{"/var/lib/dpkg/status": status}}
	if fl := detectMySQLFlavor(ctx, whole); !fl.modernMySQL() || fl.partial {
		t.Errorf("whole database: %+v", fl)
	}
	cut := &sys.Fake{Files: map[string]string{"/var/lib/dpkg/status": "Package: bash\nStatus: install ok installed\nVersion: 5.2\n"}, IncompleteFiles: map[string]bool{"/var/lib/dpkg/status": true}}
	fl := detectMySQLFlavor(ctx, cut)
	if fl.known() || !fl.partial || !strings.Contains(fl.unknownReason(), "truncated") {
		t.Errorf("truncated database: %+v", fl)
	}
	if fl := detectMySQLFlavor(ctx, &sys.Fake{}); fl.known() || fl.partial || strings.Contains(fl.unknownReason(), "truncated") {
		t.Errorf("no database: %+v", fl)
	}
	// The check that depends on the flavour reports Incomplete and says why.
	cut.Files["/etc/mysql/mysql.conf.d/mysqld.cnf"] = "[mysqld]\nbind-address=127.0.0.1\n"
	got, ev := worst(t, "NET-DB-015", cut)
	if got != check.Incomplete || !strings.Contains(ev, "truncated") {
		t.Errorf("NET-DB-015 on a truncated package database: %s\n%s", got, ev)
	}
}
