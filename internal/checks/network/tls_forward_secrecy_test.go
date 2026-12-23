package network

import (
	"crypto/tls"
	"fmt"
	"slices"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// NET-TLS-004 offers every suite with RSA key exchange that Go supports, one
// at a time, and fails when one is accepted. A suite with ECDHE and AES GCM is
// never offered as weak.
func TestTLSSuitesWithoutForwardSecrecy(t *testing.T) {
	server := func(suites ...uint16) *sys.Fake {
		f := fakeSockets(procTCP([2]string{"00000000", "01BB"}))
		f.TLSResp = map[string]sys.TLSInfo{"443/localhost/1.3": {Version: tls.VersionTLS13}, "443/localhost/1.2": {Version: tls.VersionTLS12}}
		f.TLSCipherResp = map[string]sys.TLSInfo{}
		for _, id := range suites {
			f.TLSCipherResp["443/localhost/"+fmt.Sprint(id)] = sys.TLSInfo{Version: tls.VersionTLS12, Cipher: id}
		}
		return f
	}
	for _, id := range []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_CBC_SHA256} {
		if got, ev := worst(t, "NET-TLS-004", server(id)); got != check.Fail {
			t.Errorf("%s accepted: want fail, got %s\n%s", tls.CipherSuiteName(id), got, ev)
		}
	}
	if got, ev := worst(t, "NET-TLS-004", server(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)); got != check.Pass {
		t.Errorf("only a modern suite accepted: want pass, got %s\n%s", got, ev)
	}
	for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if len(c.Name) > 13 && c.Name[:13] == "TLS_RSA_WITH_" && !slices.Contains(weakTLS12Suites, c.ID) {
			t.Errorf("%s has no forward secrecy and is not offered", c.Name)
		}
	}
}
