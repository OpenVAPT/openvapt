package web

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

const unseenSite = "server { listen 443 ssl; server_name shop.example.test; root /var/www/shop; }"

func statusOf(t *testing.T, s sys.System, id string) (check.Status, string) {
	t.Helper()
	worst, text := check.Skip, ""
	for _, r := range check.Get(id).Run(context.Background(), s) {
		text += r.Target + ": " + r.Message + " " + strings.Join(r.Evidence, " ") + "\n"
		switch {
		case r.Status == check.Fail || worst == check.Fail:
			worst = check.Fail
		case r.Status == check.Incomplete || worst == check.Incomplete:
			worst = check.Incomplete
		default:
			worst = r.Status
		}
	}
	return worst, text
}

// A request that gets no answer says nothing about the path.
func TestRequestsWithoutAnAnswerAreIncomplete(t *testing.T) {
	paths := map[string][]string{
		"WEB-EXP-001": {"/.git/HEAD", "/.git/config"}, "WEB-EXP-002": {"/.env"}, "WEB-EXP-005": {"/uploads/"},
		"WEB-CMS-001": {"/readme.html"}, "WEB-CMS-002": {"/xmlrpc.php"}, "WEB-CMS-010": {"/administrator/manifests/files/joomla.xml"},
		"WEB-CMS-011": {"/core/CHANGELOG.txt"}, "WEB-CMS-017": {"/wp-cron.php"}, "WEB-CMS-018": {"/?author=1"}, "WEB-SEC-001": {"/.well-known/security.txt"},
	}
	for id, ps := range paths {
		for _, x := range []struct {
			name string
			err  error
			want check.Status
		}{
			{"timeout", context.DeadlineExceeded, check.Incomplete},
			{"closed without a word (return 444)", &url.Error{Op: "Get", URL: "x", Err: io.EOF}, check.Pass},
		} {
			f := &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": unseenSite}, HTTPErr: map[string]error{},
				HTTPResp: map[string]sys.HTTPResponse{"https://shop.example.test/": {Status: 200, Header: http.Header{}, Body: "<html></html>"}}}
			for _, p := range ps {
				f.HTTPErr["https://shop.example.test"+p] = x.err
			}
			want := x.want
			if id == "WEB-SEC-001" && want == check.Pass {
				want = check.Fail // no security.txt is published
			}
			if got, text := statusOf(t, f, id); got != want {
				t.Errorf("%s, %s: got %v, want %v\n%s", id, x.name, got, want, text)
			}
		}
	}
}

func TestWebsitePartsThatWereNotReadAreNamed(t *testing.T) {
	plain := "server { listen 80; server_name b.example.test; root /var/www/b; }\n"
	for name, x := range map[string]struct{ conf, want string }{
		"include in a server block": {plain + "server { listen 80; include /opt/app/site.conf; }", "/opt/app/site.conf"},
		"root from an include":      {"server { listen 80; server_name b.example.test; include /opt/app/root.conf; }", "/opt/app/root.conf"},
		"root with a variable":      {plain + "server { listen 80; server_name c.example.test; root /srv/$host/public; }", "/srv/$host/public"},
		"relative root":             {"server { listen 80; server_name c.example.test; root html; }", "html"},
	} {
		f := &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": x.conf}, Infos: map[string]sys.FileInfo{"/var/www/b": {Path: "/var/www/b", IsDir: true, Mode: fs.ModeDir | 0o755}}}
		if got, text := statusOf(t, f, "WEB-DOC-001"); got != check.Incomplete || !strings.Contains(text, x.want) {
			t.Errorf("%s: got %v\n%s", name, got, text)
		}
	}
	// Certbot's TLS options hold no website.
	f := &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": "server { listen 80; server_name b.example.test; root /var/www/b; include /etc/letsencrypt/options-ssl-nginx.conf; }"},
		Infos: map[string]sys.FileInfo{"/var/www/b": {Path: "/var/www/b", IsDir: true, Mode: fs.ModeDir | 0o755}}}
	if got, text := statusOf(t, f, "WEB-DOC-001"); got != check.Pass {
		t.Errorf("certbot include: got %v\n%s", got, text)
	}
}

func TestUnreadableApplicationFilesAreIncomplete(t *testing.T) {
	root := "/var/www/shop"
	for _, x := range []struct {
		id, path string
	}{
		{"WEB-PY-001", root + "/settings/production.py"}, {"WEB-PY-002", root + "/settings/production.py"}, {"WEB-APP-007", root + "/app.py"},
		{"WEB-CMS-004", root + "/wp-config.php"}, {"WEB-CMS-006", root + "/wp-config.php"}, {"WEB-CMS-012", root + "/core/lib/Drupal.php"},
		{"WEB-CMS-014", root + "/administrator/manifests/files/joomla.xml"}, {"WEB-CMS-015", root + "/app/etc/env.php"}, {"WEB-CMS-016", root + "/config.production.json"},
	} {
		f := &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": unseenSite, x.path: "x", root + "/settings/base.py": "INSTALLED_APPS = []\nDEBUG = False\n"},
			Denied: map[string]bool{x.path: true}}
		if got, text := statusOf(t, f, x.id); got != check.Incomplete || !strings.Contains(text, x.path) {
			t.Errorf("%s: got %v\n%s", x.id, got, text)
		}
	}
	f := &denied{Fake: &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": unseenSite}}, path: root + "/.git/HEAD"}
	if got, text := statusOf(t, f, "WEB-APP-009"); got != check.Incomplete {
		t.Errorf("WEB-APP-009: got %v\n%s", got, text)
	}
}

// denied is a system where one path cannot be looked up.
type denied struct {
	*sys.Fake
	path string
}

func (d *denied) Stat(p string) (sys.FileInfo, error) {
	if p == d.path {
		return sys.FileInfo{}, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrPermission}
	}
	return d.Fake.Stat(p)
}

func TestReturnAddressLosesItsQuery(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{"/etc/nginx/nginx.conf": "http { server { listen 80; server_name b.example.test; allow 10.0.0.1; deny all; return https://other.example/cb?u=Zk3uQ81vTTa9; } }"}}
	if got, text := statusOf(t, f, "WEB-NGX-014"); got != check.Fail || strings.Contains(text, "Zk3uQ81vTTa9") || !strings.Contains(text, "other.example/cb?...") {
		t.Errorf("got %v\n%s", got, text)
	}
}

func TestCommentEndsLikeInABrowser(t *testing.T) {
	for body, want := range map[string]int{"<!-- x --!><script src=a></script>": 1, "<!-- x --><script src=a></script>": 1, "<!-- x -- ><script src=a></script>": 0} {
		if tags, _ := scanTags(body); len(tags) != want {
			t.Errorf("%q: %d tags, want %d", body, len(tags), want)
		}
	}
	if noAnswer(nil) || noAnswer(fs.ErrNotExist) || !noAnswer(errors.New("reset")) {
		t.Error("noAnswer")
	}
}

type deniedGlob struct{ *sys.Fake }

func (deniedGlob) Glob(string) ([]string, error) { return nil, fs.ErrPermission }

// A line of any length is read, and a folder that cannot be listed is a gap.
func TestServerConfigurationIsReadInFull(t *testing.T) {
	long := "# " + strings.Repeat("x", 3<<20) + "\nserver_tokens off;\n"
	f := &sys.Fake{Files: map[string]string{"/etc/nginx/nginx.conf": "http {\n" + long + "}\n"}}
	k := nginxKind
	if c := readServerConf(context.Background(), f, k); !c.Complete || !slices.ContainsFunc(c.Lines, func(l confLine) bool { return strings.Contains(l.Raw, "server_tokens") }) {
		t.Errorf("long line: complete %v, %d lines", c.Complete, len(c.Lines))
	}
	f = &sys.Fake{Files: map[string]string{"/etc/nginx/nginx.conf": "http {\n include /etc/nginx/conf.d/*.conf;\n}\n"}}
	if c := readServerConf(context.Background(), deniedGlob{f}, k); c.Complete {
		t.Error("a folder that cannot be listed counts as read")
	}
}
