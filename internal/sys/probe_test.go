package sys

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The live HTTP call reaches the configured port, sends the vhost and port
// as Host, sends the fixed Origin only when asked, and a headers-only
// request is a HEAD whose body is never read.
func TestLiveHTTPDoPortOriginAndHead(t *testing.T) {
	type seen struct{ method, host, origin string }
	var mu sync.Mutex
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, seen{r.Method, r.Host, r.Header.Get("Origin")})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("BODY"))
	}))
	defer srv.Close()
	port := portOf(t, srv.Listener.Addr().String())
	l := NewLive()
	ctx := context.Background()

	r, err := l.HTTPDo(ctx, HTTPRequest{Scheme: "http", Vhost: "shop.example.test", Port: port, Path: "/x"})
	if err != nil || r.Status != 200 || r.Body != "BODY" {
		t.Fatalf("GET on port %s: %+v %v", port, r, err)
	}
	r, err = l.HTTPDo(ctx, HTTPRequest{Scheme: "http", Vhost: "shop.example.test", Port: port, Path: "/x", Origin: true})
	if err != nil {
		t.Fatal(err)
	}
	r, err = l.HTTPDo(ctx, HTTPRequest{Scheme: "http", Vhost: "shop.example.test", Port: port, Path: "/x", HeadersOnly: true})
	if err != nil || r.Status != 200 || r.Body != "" || r.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("HEAD: %+v %v", r, err)
	}
	want := []seen{
		{"GET", "shop.example.test:" + port, ""},
		{"GET", "shop.example.test:" + port, ProbeOrigin},
		{"HEAD", "shop.example.test:" + port, ""},
	}
	if len(got) != len(want) {
		t.Fatalf("requests: %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("request %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	if !strings.HasSuffix(ProbeOrigin, ".invalid") {
		t.Error("the probe origin must use the reserved .invalid domain")
	}
}

// Ports, schemes, paths and vhosts outside the fixed shape are refused by
// every implementation before anything is sent.
func TestHTTPRequestValidation(t *testing.T) {
	bad := []HTTPRequest{
		{Scheme: "http", Vhost: "a.test", Port: "0", Path: "/"},
		{Scheme: "http", Vhost: "a.test", Port: "65536", Path: "/"},
		{Scheme: "http", Vhost: "a.test", Port: "80@evil", Path: "/"},
		{Scheme: "http", Vhost: "a.test", Port: "080", Path: "/"},
		{Scheme: "http", Vhost: "a.test", Port: "-1", Path: "/"},
		{Scheme: "ftp", Vhost: "a.test", Path: "/"},
		{Scheme: "http", Vhost: "a.test", Path: "x"},
		{Scheme: "http", Vhost: "a.test", Path: ""},
		{Scheme: "http", Vhost: "evil:1@a", Path: "/"},
		{Scheme: "http", Vhost: "a.test/x", Path: "/"},
		{Scheme: "http", Vhost: "", Path: "/"},
	}
	var b bytes.Buffer
	for _, r := range bad {
		for name, s := range map[string]System{"live": NewLive(), "fake": &Fake{}, "recorder": &Recorder{W: &b}} {
			if _, err := s.HTTPDo(context.Background(), r); !errors.Is(err, ErrBadRequest) {
				t.Errorf("%s accepted %+v: %v", name, r, err)
			}
		}
	}
	for _, p := range []string{"1", "80", "8443", "65535"} {
		if !ValidPort(p) {
			t.Errorf("port %s refused", p)
		}
	}
	if _, err := NewLive().TLS(context.Background(), "443 ", "a.test", tls.VersionTLS12, tls.VersionTLS13); !errors.Is(err, ErrBadRequest) {
		t.Errorf("TLS accepted a bad port: %v", err)
	}
}

func tlsServer(t *testing.T, cfg *tls.Config) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, portOf(t, srv.Listener.Addr().String())
}

// A TLS 1.0 server that has only RSA key exchange with 3DES must read as
// accepting TLS 1.0: Go's default suite list would miss it.
func TestLiveLegacyProbeOffersNonDefaultSuites(t *testing.T) {
	_, port := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}})
	info, err := NewLive().TLS(context.Background(), port, "example.test", tls.VersionTLS10, tls.VersionTLS10)
	if err != nil {
		t.Fatalf("TLS 1.0 with RSA and 3DES was not negotiated: %v", err)
	}
	if info.Version != tls.VersionTLS10 || info.Cipher != tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA {
		t.Errorf("negotiated %x %x", info.Version, info.Cipher)
	}
	if info.NotBefore.IsZero() || info.NotAfter.IsZero() {
		t.Error("certificate validity dates were not read")
	}
	suites := LegacyProbeSuites()
	has := map[uint16]bool{}
	for _, id := range suites {
		has[id] = true
	}
	for _, id := range []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA} {
		if !has[id] {
			t.Errorf("legacy probe list lacks %s", tls.CipherSuiteName(id))
		}
	}
	if has[tls.TLS_AES_128_GCM_SHA256] {
		t.Error("a TLS 1.3 suite is in the legacy list")
	}
}

// The group probe offers exactly the requested key exchange group.
func TestLiveTLSWithGroups(t *testing.T) {
	ctx := context.Background()
	_, hybrid := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}})
	info, err := NewLive().TLSWithGroups(ctx, hybrid, "example.test", []tls.CurveID{tls.X25519MLKEM768})
	if err != nil || info.Version != tls.VersionTLS13 || info.Group != tls.X25519MLKEM768 {
		t.Fatalf("hybrid server: %+v %v", info, err)
	}
	_, classic := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	if _, err := NewLive().TLSWithGroups(ctx, classic, "example.test", []tls.CurveID{tls.X25519MLKEM768}); err == nil {
		t.Fatal("a server without the hybrid group completed a hybrid-only handshake")
	}
	if _, err := NewLive().TLSWithGroups(ctx, classic, "example.test", nil); !errors.Is(err, ErrBadRequest) {
		t.Errorf("an empty group list must be refused: %v", err)
	}
}

func TestFakeAndRecorderProbes(t *testing.T) {
	ctx := context.Background()
	f := &Fake{
		HTTPResp: map[string]HTTPResponse{
			"https://a.test/":             {Status: 200, Body: "default"},
			"https://a.test:8443/":        {Status: 200, Body: "other port"},
			"https://a.test:8443/#origin": {Status: 200, Body: "with origin"},
		},
		TLSGroupResp: map[string]TLSInfo{"443/a.test/4588": {Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}},
		Infos: map[string]FileInfo{
			"/usr/lib/firmware/a.bin":      {Path: "/usr/lib/firmware/a.bin"},
			"/usr/lib/python3.12/x.py":     {Path: "/usr/lib/python3.12/x.py"},
			"/usr/lib/openssh/ssh-keysign": {Path: "/usr/lib/openssh/ssh-keysign", Mode: fs.ModeSetuid | 0o755},
		},
	}
	if r, _ := f.HTTPDo(ctx, HTTPRequest{Scheme: "https", Vhost: "a.test", Port: "443", Path: "/"}); r.Body != "default" {
		t.Errorf("explicit default port: %q", r.Body)
	}
	if r, _ := f.HTTPDo(ctx, HTTPRequest{Scheme: "https", Vhost: "a.test", Port: "8443", Path: "/"}); r.Body != "other port" {
		t.Errorf("port 8443: %q", r.Body)
	}
	if r, _ := f.HTTPDo(ctx, HTTPRequest{Scheme: "https", Vhost: "a.test", Port: "8443", Path: "/", Origin: true}); r.Body != "with origin" {
		t.Errorf("origin entry: %q", r.Body)
	}
	if r, _ := f.HTTPDo(ctx, HTTPRequest{Scheme: "https", Vhost: "a.test", Path: "/", Origin: true}); r.Body != "default" {
		t.Errorf("origin falls back to the plain entry: %q", r.Body)
	}
	if r, err := f.HTTPDo(ctx, HTTPRequest{Scheme: "https", Vhost: "a.test", Path: "/", HeadersOnly: true}); err != nil || r.Body != "" || r.Status != 200 {
		t.Errorf("headers only: %+v %v", r, err)
	}
	if _, err := f.TLSWithGroups(ctx, "443", "a.test", []tls.CurveID{tls.X25519MLKEM768}); err != nil {
		t.Errorf("group probe: %v", err)
	}
	if _, err := f.TLSWithGroups(ctx, "443", "a.test", []tls.CurveID{tls.X25519}); err == nil {
		t.Error("group probe answered for a group with no entry")
	}
	w, _ := f.WalkPrune(ctx, "/usr/lib", 10, []string{"/usr/lib/firmware", "/usr/lib/python*"})
	if len(w.Files) != 1 || w.Files[0].Path != "/usr/lib/openssh/ssh-keysign" || !w.Complete {
		t.Errorf("pruned walk: %+v", w)
	}
	if w, _ := f.Walk(ctx, "/usr/lib", 10); len(w.Files) != 3 {
		t.Errorf("plain walk: %+v", w)
	}

	var b bytes.Buffer
	rec := &Recorder{W: &b}
	_, _ = rec.HTTPDo(ctx, HTTPRequest{Scheme: "https", Vhost: "a.test", Port: "8443", Path: "/x"})
	_, _ = rec.HTTPDo(ctx, HTTPRequest{Scheme: "https", Vhost: "a.test", Path: "/", Origin: true})
	_, _ = rec.HTTPDo(ctx, HTTPRequest{Scheme: "https", Vhost: "a.test", Path: "/actuator/heapdump", HeadersOnly: true})
	_, _ = rec.HTTPDo(ctx, HTTPRequest{Scheme: "http", Vhost: "a.test", Path: "/"})
	_, _ = rec.TLSWithGroups(ctx, "443", "a.test", []tls.CurveID{tls.X25519MLKEM768})
	_, _ = rec.TLS(ctx, "443", "a.test", tls.VersionTLS10, tls.VersionTLS10)
	_, _ = rec.WalkPrune(ctx, "/usr/lib", 5, []string{"/usr/lib/firmware"})
	rec.Plan("run", "nft list ruleset", "nf_tables is loaded")
	out := b.String()
	for _, want := range []string{
		"GET https://127.0.0.1:8443/x (Host: a.test:8443)",
		"GET https://127.0.0.1/ (Host: a.test, Origin: " + ProbeOrigin + ")",
		"HEAD https://127.0.0.1/actuator/heapdump (Host: a.test, headers only, no body)",
		"GET http://127.0.0.1/ (Host: a.test)",
		"key exchange groups X25519MLKEM768",
		"legacy cipher suites",
		"/usr/lib (max 5 files, metadata only, skipping /usr/lib/firmware)",
		"nft list ruleset (only when nf_tables is loaded)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run lacks %q in:\n%s", want, out)
		}
	}
}

// The live pruned walk skips matching folders without calling the result
// incomplete, and still reports a cap that was hit.
func TestLiveWalkPrune(t *testing.T) {
	root := t.TempDir()
	mk := func(rel string) {
		p := root + "/" + rel
		if err := mkdirAllAndWrite(p); err != nil {
			t.Fatal(err)
		}
	}
	mk("firmware/a.bin")
	mk("python3.12/site/x.py")
	mk("openssh/ssh-keysign")
	mk("z/last")
	ctx := context.Background()
	w, err := NewLive().WalkPrune(ctx, root, 100, []string{root + "/firmware", root + "/python*"})
	if err != nil || !w.Complete || len(w.Files) != 2 {
		t.Fatalf("pruned walk: %+v %v", w, err)
	}
	for _, f := range w.Files {
		if strings.Contains(f.Path, "firmware") || strings.Contains(f.Path, "python") {
			t.Errorf("pruned folder was walked: %s", f.Path)
		}
	}
	if w, _ := NewLive().WalkPrune(ctx, root, 1, []string{root + "/firmware", root + "/python*"}); w.Complete {
		t.Error("a walk cut by the file cap must be incomplete")
	}
	if w, _ := NewLive().Walk(ctx, root, 100); len(w.Files) != 4 {
		t.Errorf("plain walk: %d files", len(w.Files))
	}
}

func mkdirAllAndWrite(p string) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte("x"), 0o644)
}

// Review 2026-12-09: the fake and the dry run refuse the TLS probes the live
// system refuses, so a check that builds a bad port cannot pass its tests.
func TestEveryImplementationRefusesBadTLSPorts(t *testing.T) {
	ctx := context.Background()
	var b bytes.Buffer
	for name, s := range map[string]System{"live": NewLive(), "fake": &Fake{}, "recorder": &Recorder{W: &b}} {
		for _, port := range []string{"0", "65536", "80x", "", "-1", "0443", " 443"} {
			if _, err := s.TLS(ctx, port, "a.test", tls.VersionTLS12, tls.VersionTLS13); !errors.Is(err, ErrBadRequest) {
				t.Errorf("%s: TLS port %q: got %v, want ErrBadRequest", name, port, err)
			}
			if _, err := s.TLSWithCiphers(ctx, port, "a.test", []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}); !errors.Is(err, ErrBadRequest) {
				t.Errorf("%s: TLSWithCiphers port %q: got %v, want ErrBadRequest", name, port, err)
			}
			if _, err := s.TLSWithGroups(ctx, port, "a.test", []tls.CurveID{tls.X25519}); !errors.Is(err, ErrBadRequest) {
				t.Errorf("%s: TLSWithGroups port %q: got %v, want ErrBadRequest", name, port, err)
			}
		}
		if _, err := s.TLSWithGroups(ctx, "443", "a.test", nil); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: TLSWithGroups with no groups: got %v, want ErrBadRequest", name, err)
		}
	}
	if strings.HasPrefix(b.String(), "tls ") || strings.Contains(b.String(), "\ntls ") || !strings.Contains(b.String(), "DENY") {
		t.Errorf("the dry run listed a refused TLS probe as planned:\n%s", b.String())
	}
}

// A body that was cut at the cap or broke off is marked, so that not finding
// something in it is never taken for its absence.
func TestLiveHTTPDoTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact":
			_, _ = w.Write(make([]byte, maxHTTPBody))
		case "/long":
			_, _ = w.Write(make([]byte, maxHTTPBody+1))
		case "/broken":
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte("<html>"))
		}
	}))
	defer srv.Close()
	port := portOf(t, srv.Listener.Addr().String())
	for path, want := range map[string]struct {
		size int
		cut  bool
	}{"/exact": {maxHTTPBody, false}, "/long": {maxHTTPBody, true}, "/broken": {6, true}, "/empty": {0, false}} {
		r, err := NewLive().HTTPDo(context.Background(), HTTPRequest{Scheme: "http", Vhost: "shop.example.test", Port: port, Path: path})
		if err != nil || len(r.Body) != want.size || r.Truncated != want.cut {
			t.Errorf("%s: %d bytes, truncated %v, %v", path, len(r.Body), r.Truncated, err)
		}
	}
}
