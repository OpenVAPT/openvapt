package web

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// A site bound only to a specific address is answered on loopback by
// another site, so it must be Incomplete and never judged or requested.
func TestSiteBoundToAnotherAddressIsNotJudgedFromLoopback(t *testing.T) {
	const bound, wild = "bound.example.test", "wild.example.test"
	conf := "<VirtualHost 192.0.2.10:80 [2001:db8::1]:80>\n ServerName " + bound + "\n</VirtualHost>\n" +
		"<VirtualHost *:80>\n ServerName " + wild + "\n</VirtualHost>\n"
	f := webFake(conf, map[string]sys.HTTPResponse{"http://" + bound + "/": html("<html>other</html>"), "http://" + wild + "/": html("<html>ok</html>")})
	for _, id := range []string{"WEB-HDR-001", "WEB-SEC-001", "WEB-TLS-001"} {
		got := map[string]check.Status{}
		for _, r := range check.Get(id).Run(context.Background(), f) {
			got[r.Target] = r.Status
			if r.Target == bound && !strings.Contains(r.Message, "127.0.0.1") {
				t.Errorf("%s: the reason is missing: %+v", id, r)
			}
		}
		if got[bound] != check.Incomplete || got[wild] == check.Incomplete || got[wild] == "" {
			t.Errorf("%s: %v", id, got)
		}
	}
}

// An https site on loopback whose plain http block is bound elsewhere must
// not pass or fail WEB-TLS-001 on another site's answer.
func TestPlainHTTPBoundElsewhereIsIncomplete(t *testing.T) {
	conf := "<VirtualHost 192.0.2.10:80>\n ServerName " + shop + "\n</VirtualHost>\n<VirtualHost *:443>\n ServerName " + shop + "\n SSLEngine on\n</VirtualHost>\n"
	f := webFake(conf, map[string]sys.HTTPResponse{"https://" + shop + "/": html("<html>ok</html>"), "http://" + shop + "/": html("<html>other</html>")})
	if r := one(t, "WEB-TLS-001", f); r.Status != check.Incomplete {
		t.Errorf("got %+v", r)
	}
}

// Which site answers on 127.0.0.1: the exact address wins over a wildcard,
// and an nginx [::] takes IPv6 only unless the configuration says otherwise.
func TestOffLoopbackAddresses(t *testing.T) {
	vh := func(addr string) string {
		return "<VirtualHost " + addr + ">\n ServerName a.example.test\n</VirtualHost>\n"
	}
	ngx := func(lines string) string { return "server {\n " + lines + "\n server_name a.example.test;\n}\n" }
	for _, tc := range []struct {
		conf, port string
		off        bool
	}{
		{vh("192.0.2.1:80"), "80", true},
		{vh("192.0.2.1:443"), "443", true},
		{vh("192.0.2.1:443 127.0.0.1:443"), "443", false},
		{vh("192.0.2.1"), "80", true},
		{vh("_default_:443"), "443", false},
		{vh("host.example.test:443"), "443", false},
		{vh("[::]:443"), "443", false},
		{vh("192.0.2.1:443") + vh("*:443"), "443", false},
		{vh("192.0.2.1:8080") + vh("*:80"), "80", false},
		{vh("192.0.2.1:8080") + vh("*:80"), "8080", true},
		{vh("*:80") + "<VirtualHost 127.0.0.1:80>\n ServerName localhost\n</VirtualHost>\n", "80", true},
		{vh("*:80") + "<VirtualHost 127.0.0.1:81>\n ServerName localhost\n</VirtualHost>\n", "80", false},
		{vh("192.0.2.1:443"), "993", false}, // a mail port is not a website
		{ngx("listen 80;"), "80", false},
		{ngx("root /srv/a;"), "80", false},
		{ngx("listen 80;") + "server {\n listen 127.0.0.1:80;\n stub_status;\n}\n", "80", true},
		{ngx("listen 80;") + "server {\n listen 127.0.0.1;\n stub_status;\n}\n", "80", true},
		{ngx("listen 80;") + "server {\n listen localhost:80;\n stub_status;\n}\n", "80", true},
		{ngx("listen 443 ssl;") + "server {\n listen 127.0.0.1;\n stub_status;\n}\n", "443", false},
		{ngx("listen [::]:80;"), "80", true},
		{ngx("listen [::]:80 ipv6only=off;"), "80", false},
		{ngx("listen 127.0.0.2:80;"), "80", true},
		{"server # shop\n\n{\n listen 192.0.2.1:80;\n server_name a.example.test;\n}\n", "80", true},
		{"server\n{ listen 192.0.2.1:80; server_name a.example.test; }\n", "80", true},
		{ngx("listen [::ffff:127.0.0.1]:80;"), "80", false},
		{ngx("listen unix:/run/a.sock;"), "80", true},
		{ngx("listen 80;\n listen 192.0.2.1:443 ssl;"), "443", true},
		{ngx("listen 192.0.2.1:80;\n listen 443 ssl;"), "80", true},
		{ngx("listen 192.0.2.1:80;\n listen 443 ssl;"), "443", false},
		{ngx("listen 192.0.2.1:8443 ssl;\n listen 443 ssl;"), "443", false},
		{ngx("listen 127.0.0.1;\n listen 192.0.2.1:443 ssl;"), "443", true},
	} {
		f := &sys.Fake{Files: map[string]string{"/etc/nginx/sites-enabled/s": tc.conf}}
		if off := collect.OffLoopback(f, "a.example.test", tc.port); off != tc.off {
			t.Errorf("port %s: off loopback = %v, want %v for\n%s", tc.port, off, tc.off, tc.conf)
		}
	}
	// The port that answers on loopback is the one assessed.
	for conf, want := range map[string]string{
		ngx("listen 192.0.2.1:8443 ssl;\n listen 443 ssl;"):                                             "443",
		"<VirtualHost 192.0.2.1:80 *:443>\n ServerName a.example.test\n SSLEngine on\n</VirtualHost>\n": "443",
	} {
		got := collect.WebTargets(&sys.Fake{Files: map[string]string{"/etc/nginx/sites-enabled/s": conf}})
		if len(got) != 1 || got[0].Port != want || got[0].OffLoopback {
			t.Errorf("got %+v, want port %s for\n%s", got, want, conf)
		}
	}
}

// Another server block that holds 127.0.0.1 exactly must not lend a site its
// clean answers.
func TestSiteBehindAnExactLoopbackBlockIsNotPassed(t *testing.T) {
	conf := "server {\n listen 80;\n server_name " + shop + ";\n}\nserver {\n listen 127.0.0.1:80;\n stub_status;\n}\n"
	f := &sys.Fake{Files: map[string]string{"/etc/nginx/sites-enabled/s": conf}, HTTPResp: map[string]sys.HTTPResponse{"http://" + shop + "/": html("<html>other</html>")}}
	for _, id := range []string{"WEB-EXP-001", "WEB-HDR-001", "WEB-TLS-001"} {
		if r := one(t, id, f); r.Status != check.Incomplete {
			t.Errorf("%s: %+v", id, r)
		}
	}
	if len(f.Requests) != 0 {
		t.Errorf("no request should be made, got %+v", f.Requests)
	}
}

// A linked web root is not followed, so nothing in it was checked.
func TestLinkedDocumentRootIsIncomplete(t *testing.T) {
	c := docRootFake()
	c.Infos["/srv/a"] = sys.FileInfo{Path: "/srv/a", Mode: fs.ModeSymlink | 0o777}
	for _, id := range []string{"WEB-DOC-001", "WEB-DOC-002", "WEB-DOC-003"} {
		rs := check.Get(id).Run(context.Background(), c)
		if len(rs) != 2 || rs[0].Target != "/srv/a" || rs[0].Status != check.Incomplete || rs[1].Status != check.Pass {
			t.Errorf("%s: %+v", id, rs)
		}
	}
}

type countingWalks struct {
	*sys.Fake
	n     atomic.Int32
	block atomic.Bool
}

func (c *countingWalks) Walk(ctx context.Context, root string, n int) (sys.WalkResult, error) {
	c.n.Add(1)
	if c.block.Load() && strings.HasSuffix(root, "/b") {
		<-ctx.Done()
		return sys.WalkResult{}, ctx.Err()
	}
	return c.Fake.Walk(ctx, root, n)
}

func docRootFake() *countingWalks {
	f := &sys.Fake{
		Files: map[string]string{"/etc/apache2/sites-enabled/a.conf": "<VirtualHost *:80>\n ServerName a.example.test\n DocumentRoot /srv/a\n</VirtualHost>\n<VirtualHost *:80>\n ServerName b.example.test\n DocumentRoot /srv/b\n</VirtualHost>\n"},
		Infos: map[string]sys.FileInfo{"/srv/b/index.html": {Path: "/srv/b/index.html", Mode: 0o644}},
	}
	for i := range 40 {
		p := fmt.Sprintf("/srv/a/%02d.sql", i)
		f.Infos[p] = sys.FileInfo{Path: p, Mode: 0o644}
	}
	return &countingWalks{Fake: f}
}

func TestDocumentRootsAreWalkedOnceAndCountedRight(t *testing.T) {
	c := docRootFake()
	var secrets []check.Result
	for _, id := range []string{"WEB-DOC-001", "WEB-DOC-002", "WEB-DOC-003"} {
		rs := check.Get(id).Run(context.Background(), c)
		if len(rs) != 2 {
			t.Fatalf("%s: %+v", id, rs)
		}
		if id == "WEB-DOC-001" {
			secrets = rs
		}
	}
	if c.n.Load() != 2 {
		t.Errorf("2 roots were walked %d times", c.n.Load())
	}
	for _, r := range secrets {
		if r.Target == "/srv/a" && (!strings.HasPrefix(r.Message, "40 ") || len(r.Evidence) != 31 || r.Evidence[30] != "... and 10 more") {
			t.Errorf("wrong count: %s, %d lines", r.Message, len(r.Evidence))
		}
	}
}

// A walk cut short by its time limit is never stored as a result.
func TestDocumentRootWalkResumesAfterATimeout(t *testing.T) {
	c := docRootFake()
	c.block.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	check.Get("WEB-DOC-001").Run(ctx, c)
	c.block.Store(false)
	rs := check.Get("WEB-DOC-002").Run(context.Background(), c)
	if len(rs) != 2 || rs[0].Status != check.Pass || rs[1].Status != check.Pass {
		t.Fatalf("got %+v", rs)
	}
	if c.n.Load() != 3 {
		t.Errorf("the finished root should not be walked again: %d walks", c.n.Load())
	}
}

// A site that answers plain HTTP on any port of its own block is not passed
// because port 80 is closed, and its port 80 request is made only once.
func TestPlainPortsOfAnHTTPSSiteAreJudged(t *testing.T) {
	refused := fmt.Errorf("dial: %w", syscall.ECONNREFUSED)
	const u = shop
	for _, x := range []struct {
		name, listens string
		resp          map[string]sys.HTTPResponse
		err           map[string]error
		want          check.Status
	}{
		{"content on 8080", "listen 8080; listen 8443 ssl;", map[string]sys.HTTPResponse{"https://" + u + ":8443/": html("s"), "http://" + u + ":8080/": html("p")}, map[string]error{"http://" + u + "/": refused}, check.Fail},
		{"redirect on 80", "listen 80; listen 443 ssl;", map[string]sys.HTTPResponse{"https://" + u + "/": html("s"), "http://" + u + "/": {Status: 301, Header: http.Header{"Location": {"https://" + u + "/"}}}}, nil, check.Pass},
		{"two HTTPS ports", "listen 443 ssl; listen 8443 ssl;", map[string]sys.HTTPResponse{"https://" + u + "/": html("s"), "https://" + u + ":8443/": html("s")}, map[string]error{"http://" + u + "/": refused}, check.Pass},
		{"8080 elsewhere", "listen 192.0.2.1:8080; listen 443 ssl;", map[string]sys.HTTPResponse{"https://" + u + "/": html("s")}, map[string]error{"http://" + u + "/": refused}, check.Incomplete},
	} {
		f := &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": "server { " + x.listens + " server_name " + u + "; }"}, HTTPResp: x.resp, HTTPErr: x.err}
		if r := one(t, "WEB-TLS-001", f); r.Status != x.want {
			t.Errorf("%s: %+v", x.name, r)
		}
		seen := map[string]int{}
		for _, r := range f.Requests {
			k := r.Scheme + r.EffectivePort()
			if seen[k]++; seen[k] > 1 {
				t.Errorf("%s: %s was requested twice", x.name, k)
			}
		}
	}
}

// The block on another address is reported beside the one that answers.
func TestSecondBlockOnAnotherAddressIsReported(t *testing.T) {
	vh := func(a string) string {
		return "<VirtualHost " + a + ":443>\n ServerName " + shop + "\n SSLEngine on\n</VirtualHost>\n"
	}
	f := webFake(vh("127.0.0.1")+vh("192.0.2.1"), map[string]sys.HTTPResponse{"https://" + shop + "/": html("ok")})
	rs := check.Get("WEB-HDR-001").Run(context.Background(), f)
	if len(rs) != 2 || rs[0].Status == check.Incomplete || rs[1].Status != check.Incomplete || rs[1].Target != shop+collect.OtherAddress {
		t.Errorf("got %+v", rs)
	}
}

// A configuration file that cannot be read whole must show in every family
// of checks that depends on it, not read as "no websites".
func TestUnreadableConfigurationIsIncomplete(t *testing.T) {
	const conf = "/etc/nginx/conf.d/a.conf"
	f := &sys.Fake{Files: map[string]string{conf: "server { server_name a.test; }"}, IncompleteFiles: map[string]bool{conf: true}}
	for _, id := range []string{"WEB-HDR-001", "WEB-TLS-001", "WEB-DOC-001", "WEB-CMS-012", "WEB-APP-009"} {
		if r := one(t, id, f); r.Status != check.Incomplete || !strings.Contains(r.Message, conf) {
			t.Errorf("%s: %+v", id, r)
		}
	}
}

// swapped is a web root found to be a link when its walk begins.
type swapped struct{ *sys.Fake }

func (s swapped) Walk(ctx context.Context, root string, n int) (sys.WalkResult, error) {
	if root == "/srv/b" {
		return sys.WalkResult{Linked: true}, nil
	}
	return s.Fake.Walk(ctx, root, n)
}

func TestDocumentRootSwappedBeforeTheWalkIsIncomplete(t *testing.T) {
	rs := check.Get("WEB-DOC-001").Run(context.Background(), &swapped{docRootFake().Fake})
	if len(rs) != 2 || rs[1].Target != "/srv/b" || rs[1].Status != check.Incomplete {
		t.Errorf("got %+v", rs)
	}
}

// A name in two blocks on two HTTPS ports still gets one port 80 request.
func TestPort80IsRequestedOnceForTwoHTTPSPorts(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": "server { listen 443 ssl; server_name " + shop + "; }\nserver { listen 8443 ssl; server_name " + shop + "; }"},
		HTTPResp: map[string]sys.HTTPResponse{"https://" + shop + "/": html("s"), "https://" + shop + ":8443/": html("s"), "http://" + shop + "/": html("p")}}
	rs := check.Get("WEB-TLS-001").Run(context.Background(), f)
	n := 0
	for _, r := range f.Requests {
		if r.Scheme == "http" {
			n++
		}
	}
	if len(rs) != 2 || rs[0].Status != check.Fail || rs[1].Status != check.Fail || n != 1 {
		t.Errorf("%d plain requests, results %+v", n, rs)
	}
}

// Lock files left out by the document root limit are said, even when none of
// the searched folders has one.
func TestLockFileCheckSaysWhatItLeftOut(t *testing.T) {
	var b strings.Builder
	for i := range 40 {
		fmt.Fprintf(&b, "root /data/r%02d/public;\n", i)
	}
	f := &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": b.String(), "/data/r39/public/yarn.lock": ""}}
	if r := one(t, "WEB-APP-008", f); r.Status != check.Incomplete {
		t.Errorf("got %+v", r)
	}
}

// slowFake lets every check reach the discovery at the same moment.
type slowFake struct {
	*sys.Fake
	n atomic.Int32
}

func (s *slowFake) HTTPDo(ctx context.Context, r sys.HTTPRequest) (sys.HTTPResponse, error) {
	s.n.Add(1)
	select {
	case <-time.After(20 * time.Millisecond):
		return html("ok"), nil
	case <-ctx.Done():
		return sys.HTTPResponse{}, ctx.Err()
	}
}

func TestHomePagesAreRequestedOnceBySideBySideChecks(t *testing.T) {
	f := &slowFake{Fake: &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": "server { listen 80; server_name a.test; }\nserver { listen 80; server_name b.test; }"}}}
	// A check that runs out of time first must not leave a wrong answer.
	short, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	Sites(short, f)
	cancel()
	f.n.Store(0)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if n := len(Sites(context.Background(), f)); n != 2 {
				t.Errorf("%d sites", n)
			}
		})
	}
	wg.Wait()
	if n := f.n.Load(); n < 1 || n > 2 {
		t.Errorf("%d requests for two sites", n)
	}
}

// stopped answers like a live system whose check ran out of time.
type stopped struct{ *sys.Fake }

func (s *stopped) HTTPDo(ctx context.Context, r sys.HTTPRequest) (sys.HTTPResponse, error) {
	if err := ctx.Err(); err != nil {
		return sys.HTTPResponse{}, err
	}
	return s.Fake.HTTPDo(ctx, r)
}

// A check stopped while it asks for the page that cannot exist must not
// leave "no answer" behind for the checks after it.
func TestStoppedBaselineIsNotRemembered(t *testing.T) {
	s := &stopped{webFake("", map[string]sys.HTTPResponse{"http://a.example.test" + baselinePath: html("same")})}
	st := Site{Name: "a.example.test", Port: "80"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := softBaseline(ctx, s, st); ok {
		t.Fatal("a stopped request gave an answer")
	}
	if r, ok := softBaseline(context.Background(), s, st); !ok || r.Status != 200 {
		t.Errorf("the stopped check's failure was kept: %+v", r)
	}
}
