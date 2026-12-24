package network

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func goodLeaf() sys.TLSInfo {
	now := time.Now()
	return sys.TLSInfo{Version: tls.VersionTLS13, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(80 * 24 * time.Hour), PublicKeyAlgorithm: "RSA", PublicKeyBits: 3072, SignatureAlgorithm: "SHA256-RSA"}
}

// mailFake has one mail service that listens on ip and port, hex as in
// /proc/net/tcp. Extra responses are keyed by version or suite.
func mailFake(ip, hexPort, port string, base sys.MailTLS, extra ...string) *sys.Fake {
	f := fakeSockets(procTCP([2]string{ip, hexPort}))
	f.StartTLSResp = map[string]sys.MailTLS{port + "/localhost/1.3": base}
	for _, k := range extra {
		f.StartTLSResp[port+"/localhost/"+k] = base
	}
	return f
}

func TestMailStartTLSChecks(t *testing.T) {
	const pub, lo = "00000000", "0100007F"
	good := sys.MailTLS{TLSInfo: goodLeaf(), Login: sys.LoginOffered}
	with := func(edit func(*sys.MailTLS)) sys.MailTLS { m := good; edit(&m); return m }
	none := func(l sys.MailLogin) sys.MailTLS { return sys.MailTLS{Login: l} }
	rc4, cbc := fmt.Sprint(tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA), fmt.Sprint(tls.TLS_RSA_WITH_AES_128_CBC_SHA)
	expired := with(func(m *sys.MailTLS) { m.NotAfter = time.Now().Add(-time.Hour) })
	soon := with(func(m *sys.MailTLS) {
		m.NotBefore, m.NotAfter = time.Now().Add(-85*24*time.Hour), time.Now().Add(5*24*time.Hour)
	})
	small := with(func(m *sys.MailTLS) { m.PublicKeyBits = 1024 })
	ed := with(func(m *sys.MailTLS) { m.PublicKeyAlgorithm, m.PublicKeyBits = "Ed25519", 0 })
	noCert := with(func(m *sys.MailTLS) { m.TLSInfo = sys.TLSInfo{Version: tls.VersionTLS13} })
	const P, F, S, I = check.Pass, check.Fail, check.Skip, check.Incomplete
	for _, c := range []struct {
		name, ip, hex, port string
		base                sys.MailTLS
		extra               []string
		want                map[string]check.Status // by the last three digits; the others must be Pass or Skip
	}{
		{"good submission", pub, "024B", "587", good, nil, map[string]check.Status{"005": P, "006": P, "007": P, "008": P, "009": P, "010": S}},
		{"good mail exchanger", pub, "0019", "25", good, nil, map[string]check.Status{"005": P, "006": S, "007": S, "008": S, "009": S, "010": P}},
		{"IMAP login in clear text", pub, "008F", "143", none(sys.LoginOffered), nil, map[string]check.Status{"005": F, "006": S, "007": S, "008": S, "009": S, "010": S}},
		{"IMAP without a login", pub, "008F", "143", none(sys.LoginRefused), nil, map[string]check.Status{"005": P}},
		{"IMAP that does not say", pub, "008F", "143", none(sys.LoginUnknown), nil, map[string]check.Status{"005": I}},
		{"POP3 login in clear text", pub, "006E", "110", none(sys.LoginOffered), nil, map[string]check.Status{"005": F}},
		{"submission login in clear text", pub, "024B", "587", none(sys.LoginOffered), nil, map[string]check.Status{"005": F}},
		{"relay without TLS or login", pub, "0019", "25", none(sys.LoginRefused), nil, map[string]check.Status{"005": P, "010": F}},
		{"relay login in clear text", pub, "0019", "25", none(sys.LoginOffered), nil, map[string]check.Status{"005": F, "010": F}},
		{"old version", pub, "024B", "587", good, []string{"1.1"}, map[string]check.Status{"006": F, "007": P}},
		{"old version on a relay", pub, "0019", "25", good, []string{"1.0"}, map[string]check.Status{"006": S, "010": F}},
		{"weak suite", pub, "008F", "143", good, []string{cbc}, map[string]check.Status{"006": P, "007": F}},
		{"RC4 on a relay", pub, "0019", "25", good, []string{rc4}, map[string]check.Status{"010": F}},
		{"CBC on a relay is let through", pub, "0019", "25", good, []string{cbc}, map[string]check.Status{"010": P}},
		{"expired", pub, "006E", "110", expired, nil, map[string]check.Status{"008": F, "009": P}},
		{"expires soon", pub, "006E", "110", soon, nil, map[string]check.Status{"008": F}},
		{"expired on a relay", pub, "0019", "25", expired, nil, map[string]check.Status{"008": S, "010": F}},
		{"small key", pub, "024B", "587", small, nil, map[string]check.Status{"008": P, "009": F}},
		{"small key on a relay", pub, "0019", "25", small, nil, map[string]check.Status{"010": F}},
		{"Ed25519", pub, "024B", "587", ed, nil, map[string]check.Status{"009": P}},
		{"no certificate", pub, "024B", "587", noCert, nil, map[string]check.Status{"008": I, "009": I}},
		{"no certificate on a relay", pub, "0019", "25", noCert, nil, map[string]check.Status{"010": I}},
		{"loopback only", lo, "024B", "587", none(sys.LoginOffered), nil, map[string]check.Status{"005": S, "006": S, "007": S, "008": S, "009": S}},
		{"another address only", "0A0200C0", "024B", "587", none(sys.LoginOffered), nil, map[string]check.Status{"005": I, "006": I, "007": I, "008": I, "009": I}},
		{"another port", pub, "01D1", "465", good, nil, map[string]check.Status{"005": S, "006": S, "010": S}},
	} {
		f := mailFake(c.ip, c.hex, c.port, c.base, c.extra...)
		for _, n := range []string{"005", "006", "007", "008", "009", "010"} {
			got, ev := worst(t, "NET-MAIL-"+n, f)
			want, set := c.want[n]
			if set && got != want || !set && got != P && got != S {
				t.Errorf("%s: NET-MAIL-%s is %s, want %q\n%s", c.name, n, got, want, ev)
			}
		}
	}
}

// failing answers StartTLS with one error for every probe after the first ok
// ones.
type failing struct {
	*sys.Fake
	ok  int
	err error
}

func (f *failing) StartTLS(ctx context.Context, port, sni string, minV, maxV uint16, suites []uint16) (sys.MailTLS, error) {
	if f.ok--; f.ok >= 0 {
		return f.Fake.StartTLS(ctx, port, sni, minV, maxV, suites)
	}
	return sys.MailTLS{}, f.err
}

// A probe that ended without an answer proves nothing in either direction.
func TestMailProbeWithoutAnAnswerIsIncomplete(t *testing.T) {
	good := sys.MailTLS{TLSInfo: goodLeaf(), Login: sys.LoginOffered}
	for _, err := range []error{fmt.Errorf("%w: connection refused", sys.ErrNoHandshake), fmt.Errorf("%w: %w", sys.ErrNoHandshake, os.ErrDeadlineExceeded), errors.New("read tcp: i/o timeout"), errors.New("read: connection reset by peer")} {
		for ok := range 2 {
			for id, port := range map[string][2]string{"NET-MAIL-005": {"024B", "587"}, "NET-MAIL-006": {"024B", "587"}, "NET-MAIL-007": {"008F", "143"}, "NET-MAIL-008": {"006E", "110"}, "NET-MAIL-009": {"006E", "110"}, "NET-MAIL-010": {"0019", "25"}} {
				f := &failing{Fake: mailFake("00000000", port[0], port[1], good), ok: ok, err: err}
				st := check.Pass
				for _, r := range check.Get(id).Run(context.Background(), f) {
					if r.Status != check.Pass {
						st = r.Status
					}
				}
				want := check.Incomplete
				// One good handshake is all that the certificate checks need, and
				// a failed handshake after STARTTLS still shows that TLS is offered.
				if ok == 1 && (id == "NET-MAIL-005" || id == "NET-MAIL-008" || id == "NET-MAIL-009") || id == "NET-MAIL-005" && !errors.Is(err, sys.ErrNoHandshake) {
					want = check.Pass
				}
				if st != want {
					t.Errorf("%s after %d good answers, then %v: %s, want %s", id, ok, err, st, want)
				}
			}
		}
	}
}

// A service that speaks TLS 1.0 and nothing newer fails the first handshake.
// The old version is still found.
func TestMailServiceWithOldTLSOnly(t *testing.T) {
	for id, port := range map[string][2]string{"NET-MAIL-006": {"024B", "587"}, "NET-MAIL-010": {"0019", "25"}} {
		f := &oldOnly{mailFake("00000000", port[0], port[1], sys.MailTLS{TLSInfo: goodLeaf()}, "1.0")}
		rs := check.Get(id).Run(context.Background(), f)
		if len(rs) != 1 || rs[0].Status != check.Fail || !strings.Contains(strings.Join(rs[0].Evidence, " "), "TLS 1.0 accepted") {
			t.Errorf("%s: %+v", id, rs)
		}
	}
}

type oldOnly struct{ *sys.Fake }

func (f *oldOnly) StartTLS(ctx context.Context, port, sni string, minV, maxV uint16, suites []uint16) (sys.MailTLS, error) {
	if maxV > tls.VersionTLS11 {
		return sys.MailTLS{}, errors.New("remote error: tls: protocol version not supported")
	}
	return f.Fake.StartTLS(ctx, port, sni, minV, maxV, suites)
}

func TestMailChecksNeedTheListeningPorts(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{"/proc/net/tcp": procTCP([2]string{"00000000", "024B"})}, IncompleteFiles: map[string]bool{"/proc/net/tcp": true}}
	if rs := check.Get("NET-MAIL-005").Run(context.Background(), f); len(rs) != 1 || rs[0].Status != check.Incomplete {
		t.Errorf("%+v", rs)
	}
}
