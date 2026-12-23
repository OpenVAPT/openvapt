package sys

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// mailServer is a loopback mail service for one connection at a time. It sends
// the greeting, then the next answer for each line it gets, and starts TLS
// after the answer that follows STARTTLS or STLS when cfg is set. What it was
// sent goes to the channel.
func mailServer(t *testing.T, cfg *tls.Config, answers ...string) (port string, got <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	lines := make(chan string, 100)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			serveMail(c, cfg, answers, lines)
		}
	}()
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port, lines
}

func serveMail(c net.Conn, cfg *tls.Config, answers []string, lines chan<- string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	for i, a := range answers {
		if i > 0 {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			lines <- l
			if cfg != nil && strings.HasSuffix(l, "STARTTLS\r\n") || strings.HasSuffix(l, "STLS\r\n") {
				_, _ = io.WriteString(c, a)
				if cfg != nil && (strings.HasPrefix(a, "220") || strings.HasPrefix(a, "+OK") || strings.Contains(a, "a1 OK")) {
					s := tls.Server(c, cfg)
					if s.Handshake() == nil {
						rest, _ := io.ReadAll(s)
						lines <- "after TLS: " + string(rest)
					}
					return
				}
				continue
			}
		}
		if _, err := io.WriteString(c, a); err != nil {
			return
		}
	}
	_, _ = io.Copy(io.Discard, r)
}

func testCert(t *testing.T) *tls.Config {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	defer srv.Close()
	return &tls.Config{Certificates: srv.TLS.Certificates}
}

func ask(port, proto string, minV, maxV uint16, suites ...uint16) (MailTLS, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return startTLS(ctx, port, proto, "mail.example.test", minV, maxV, suites)
}

func drain(got <-chan string) (out string) {
	for {
		select {
		case l := <-got:
			out += l
		case <-time.After(300 * time.Millisecond):
			return out
		}
	}
}

const ehloTLS = "250-mail.example.test\r\n250-SIZE 1000\r\n250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n"

func TestStartTLSSendsOnlyTheGreetingAndTheRequest(t *testing.T) {
	cfg := testCert(t)
	for _, c := range []struct {
		proto   string
		answers []string
		login   MailLogin
		sent    string
	}{
		{"smtp", []string{"220-mail.example.test\r\n220 ESMTP\r\n", ehloTLS, "220 ready\r\n"}, LoginOffered, "EHLO [127.0.0.1]\r\nSTARTTLS\r\nafter TLS: "},
		{"smtp", []string{"220 x\r\n", "250-x\r\n250 starttls\r\n", "220\r\n"}, LoginRefused, "EHLO [127.0.0.1]\r\nSTARTTLS\r\nafter TLS: "},
		{"imap", []string{"* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] ready\r\n", "* OK still here\r\na1 OK begin\r\n"}, LoginRefused, "a1 STARTTLS\r\nafter TLS: "},
		{"imap", []string{"* OK ready\r\n", "a1 OK begin\r\n"}, LoginUnknown, "a1 STARTTLS\r\nafter TLS: "},
		{"pop3", []string{"+OK ready\r\n", "+OK begin\r\n"}, LoginUnknown, "STLS\r\nafter TLS: "},
	} {
		port, got := mailServer(t, cfg, c.answers...)
		info, err := ask(port, c.proto, tls.VersionTLS12, tls.VersionTLS13)
		if err != nil || info.Version != tls.VersionTLS13 || info.NotAfter.IsZero() || info.PublicKeyBits < 2048 || info.Login != c.login {
			t.Errorf("%s: %+v %v", c.proto, info, err)
		}
		if sent := drain(got); sent != c.sent {
			t.Errorf("%s: sent %q, want %q", c.proto, sent, c.sent)
		}
	}
}

func TestStartTLSNotOffered(t *testing.T) {
	for _, c := range []struct {
		proto   string
		answers []string
		login   MailLogin
	}{
		{"smtp", []string{"220 x\r\n", "250-x\r\n250 AUTH PLAIN\r\n"}, LoginOffered},
		{"smtp", []string{"220 x\r\n", "250-x\r\n250 AUTH=LOGIN\r\n"}, LoginOffered},
		{"smtp", []string{"220 x\r\n", "250 x\r\n"}, LoginRefused},
		{"smtp", []string{"220 x\r\n", "250 STARTTLS\r\n"}, LoginRefused}, // the server's name, not an extension
		{"smtp", []string{"220 x\r\n", "502 what\r\n"}, LoginRefused},
		{"imap", []string{"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] x\r\n", "a1 BAD what\r\n"}, LoginOffered},
		{"imap", []string{"* OK [CAPABILITY IMAP4rev1 LOGINDISABLED] x\r\n", "a1 NO\r\n"}, LoginRefused},
		{"imap", []string{"* OK x\r\n", "a1 BAD what\r\n"}, LoginUnknown},
		{"imap", []string{"* PREAUTH hello\r\n", "a1 BAD what\r\n"}, LoginOffered},
		{"pop3", []string{"+OK x\r\n", "-ERR what\r\n"}, LoginOffered},
	} {
		port, _ := mailServer(t, nil, c.answers...)
		info, err := ask(port, c.proto, tls.VersionTLS12, tls.VersionTLS13)
		if !errors.Is(err, ErrNoStartTLS) || !errors.Is(err, ErrNoHandshake) || info.Login != c.login || info.Version != 0 {
			t.Errorf("%s %q: %+v %v", c.proto, c.answers, info, err)
		}
	}
}

// An answer that is cut off, too long, out of turn or against the protocol is
// an error of its own. It is never read as "no TLS" or as a refused version.
func TestStartTLSHostileAnswers(t *testing.T) {
	long := strings.Repeat("x", mailMaxLine)
	for _, c := range []struct {
		proto   string
		answers []string
	}{
		{"smtp", []string{""}},
		{"smtp", []string{"220 x"}},
		{"smtp", []string{"220 x\n"}},
		{"smtp", []string{"220 a\rb\r\n"}},
		{"smtp", []string{"220 " + long + "\r\n"}},
		{"smtp", []string{strings.Repeat("220-x\r\n", 1000)}},
		{"smtp", []string{"SSH-2.0-x\r\n"}},
		{"smtp", []string{"220-x\r\n250 y\r\n"}},
		{"smtp", []string{"554 go away\r\n"}},
		{"smtp", []string{"421 busy\r\n"}},
		{"smtp", []string{"220 x\r\n250-x\r\n250 y\r\n"}}, // answers before the question
		{"smtp", []string{"220 x\r\n", "250-x\r\n250 STARTTLS\r\n220 go\r\n"}},
		{"smtp", []string{"220 x\r\n", "250-x\r\n250-STARTTLS\r\n"}}, // cut off
		{"smtp", []string{"220 x\r\n", "550 no\r\n"}},
		{"smtp", []string{"220 x\r\n", ehloTLS, "454 not now\r\n"}},
		{"smtp", []string{"220 x\r\n", ehloTLS, ""}},
		{"imap", []string{"* BYE full\r\n"}},
		{"imap", []string{"220 x\r\n"}},
		{"imap", []string{"* OK x\r\n", "* BYE\r\n"}},
		{"imap", []string{"* OK x\r\n", "a2 OK\r\n"}},
		{"imap", []string{"* OK x\r\n", strings.Repeat("* 1 EXISTS\r\n", 1000)}},
		{"imap", []string{"* OK [CAPABILITY STARTTLS] x\r\n", "a1 NO later\r\n"}},
		{"pop3", []string{"-ERR no\r\n"}},
		{"pop3", []string{"+OK x\r\n+OK y\r\n"}},
		{"pop3", []string{"+OK x\r\n", "-ERR [SYS/TEMP] later\r\n"}},
		{"pop3", []string{"+OK x\r\n", "OK\r\n"}},
	} {
		port, _ := mailServer(t, nil, c.answers...)
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		_, err := startTLS(ctx, port, c.proto, "a.test", tls.VersionTLS12, tls.VersionTLS13, nil)
		cancel()
		if !errors.Is(err, ErrNoHandshake) || errors.Is(err, ErrNoStartTLS) {
			t.Errorf("%s %.60q: %v", c.proto, c.answers, err)
		}
	}
}

// Clear text that arrives with the last answer before TLS is thrown away: it
// is neither read as an answer nor taken into the TLS session.
func TestStartTLSDropsInjectedClearText(t *testing.T) {
	port, _ := mailServer(t, testCert(t), "220 x\r\n", ehloTLS, "220 ready\r\n250-x\r\n250 AUTH PLAIN\r\n")
	info, err := ask(port, "smtp", tls.VersionTLS12, tls.VersionTLS13)
	// The extra lines come in one packet with the answer, or just after it.
	// In the second case the handshake fails with an error that says so.
	if err == nil && info.Version != tls.VersionTLS13 || err != nil && !errors.Is(err, ErrNoHandshake) {
		t.Errorf("%+v %v", info, err)
	}
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		r := bufio.NewReader(server)
		_, _ = io.WriteString(server, "+OK x\r\n")
		_, _ = r.ReadString('\n')
		_, _ = io.WriteString(server, "+OK go\r\n-ERR injected\r\n") // one write is one read here
		_, _ = io.WriteString(server, "TLS")
	}()
	if login, err := askTLS(client, "pop3"); err != nil || login != LoginUnknown {
		t.Fatalf("%v %v", login, err)
	}
	if rest, _ := io.ReadAll(client); string(rest) != "TLS" {
		t.Errorf("left for the handshake: %q", rest)
	}
}

func TestStartTLSRefusedHandshake(t *testing.T) {
	cfg := testCert(t)
	cfg.MinVersion = tls.VersionTLS12
	port, _ := mailServer(t, cfg, "220 x\r\n", ehloTLS, "220 go\r\n")
	if _, err := ask(port, "smtp", tls.VersionTLS11, tls.VersionTLS11); err == nil || errors.Is(err, ErrNoHandshake) {
		t.Errorf("TLS 1.1: %v", err)
	}
	if _, err := ask(port, "smtp", tls.VersionTLS12, tls.VersionTLS12, tls.TLS_RSA_WITH_RC4_128_SHA); err == nil || errors.Is(err, ErrNoHandshake) {
		t.Errorf("RC4: %v", err)
	}
	old := testCert(t)
	old.MinVersion, old.MaxVersion, old.CipherSuites = tls.VersionTLS10, tls.VersionTLS10, []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}
	port, _ = mailServer(t, old, "+OK\r\n", "+OK\r\n")
	if info, err := ask(port, "pop3", tls.VersionTLS10, tls.VersionTLS10); err != nil || info.Version != tls.VersionTLS10 {
		t.Errorf("TLS 1.0 with 3DES: %+v %v", info, err)
	}
	port, _ = mailServer(t, nil, "220 x\r\n", ehloTLS, "220 go\r\n550 this is not TLS\r\n220 and not this\r\n")
	if _, err := ask(port, "smtp", tls.VersionTLS12, tls.VersionTLS13); err == nil {
		t.Error("clear text after the answer was read as a handshake")
	}
}

func TestStartTLSOnlyOnMailPorts(t *testing.T) {
	ctx := context.Background()
	var b bytes.Buffer
	for name, s := range map[string]System{"live": NewLive(), "fake": &Fake{}, "recorder": &Recorder{W: &b}} {
		for _, port := range []string{"", "0", "22", "443", "465", "993", "995", "025", "2525", "25 "} {
			if _, err := s.StartTLS(ctx, port, "a.test", tls.VersionTLS12, tls.VersionTLS13, nil); !errors.Is(err, ErrBadRequest) {
				t.Errorf("%s: port %q: got %v, want ErrBadRequest", name, port, err)
			}
		}
	}
	if s := b.String(); strings.Contains(s, "tls    ") {
		t.Errorf("the dry run listed a refused request as planned:\n%s", s)
	}
}
