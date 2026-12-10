package collect

import (
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

// Regression tests for the independent review of 2026-12-09.

func TestOneLineServerBlockIsDiscovered(t *testing.T) {
	conf := "server { listen 8443 ssl; server_name one.example.test; location / { return 204; } }\nserver { listen 80; server_name two.example.test; }\n"
	got := map[string]string{}
	for _, tg := range WebTargets(&sys.Fake{Files: map[string]string{"/etc/nginx/sites-enabled/s": conf}}) {
		got[tg.Name] = tg.Scheme + ":" + tg.Port
	}
	if len(got) != 2 || got["one.example.test"] != "https:8443" || got["two.example.test"] != "http:80" {
		t.Errorf("one-line server blocks: got %v", got)
	}
}

func TestNFTPolicyDropWithUnconditionalAccept(t *testing.T) {
	const head = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
	if v4, v6 := NFTInputDeny(head + "\t\tcounter accept\n\t}\n}\n"); v4 || v6 {
		t.Error("policy drop with an unconditional accept rule drops nothing")
	}
	if v4, v6 := NFTInputDeny(head + "\t\tiif \"lo\" accept\n\t\ttcp dport 22 accept\n\t}\n}\n"); !v4 || !v6 {
		t.Error("policy drop with conditional accept rules drops unmatched input")
	}
	if v4, _ := NFTInputDeny(head + "\t\ttcp dport 22 accept\n\t\tdrop\n\t\taccept\n\t}\n}\n"); !v4 {
		t.Error("an accept after a final drop is never reached")
	}
}

func TestUFWEarlierDenyShadowsLaterAllow(t *testing.T) {
	const head = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
	for _, tc := range []struct {
		name, rows string
		open       bool
	}{
		{"deny before allow", "3306/tcp                   DENY IN     Anywhere\n3306/tcp                   ALLOW IN    Anywhere\n", false},
		{"reject of any protocol before allow", "3306                       REJECT IN   Anywhere\n3306/tcp                   ALLOW IN    Anywhere\n", false},
		{"allow before deny", "3306/tcp                   ALLOW IN    Anywhere\n3306/tcp                   DENY IN     Anywhere\n", true},
		{"deny of one source before allow", "3306/tcp                   DENY IN     203.0.113.9\n3306/tcp                   ALLOW IN    Anywhere\n", true},
		{"deny of another port before allow", "3307/tcp                   DENY IN     Anywhere\n3306/tcp                   ALLOW IN    Anywhere\n", true},
		{"IPv4 deny does not shadow the IPv6 allow", "3306/tcp                   DENY IN     Anywhere\n3306/tcp (v6)              ALLOW IN    Anywhere (v6)\n", true},
	} {
		open := false
		for _, r := range parseUFW(head + tc.rows) {
			open = open || (r.Any() && r.From <= 3306 && 3306 <= r.To)
		}
		if open != tc.open {
			t.Errorf("%s: port 3306 open from anywhere = %v, want %v", tc.name, open, tc.open)
		}
	}
}
