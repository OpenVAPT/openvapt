package network

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// A certificate served on loopback for a site bound to another address is
// another site's certificate, so no handshake is made for it.
func TestTLSSiteBoundToAnotherAddressIsIncomplete(t *testing.T) {
	site := func(addr string) *sys.Fake {
		f := fakeSockets(procTCP([2]string{"00000000", "01BB"}))
		f.Files["/etc/apache2/sites-enabled/a.conf"] = "<VirtualHost " + addr + ":443>\n ServerName a.example.test\n SSLEngine on\n</VirtualHost>\n"
		f.TLSResp = map[string]sys.TLSInfo{"443/a.example.test/1.3": {Version: 0x0304, NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: "SHA1-RSA", PublicKeyAlgorithm: "RSA", PublicKeyBits: 512}}
		return f
	}
	for _, id := range []string{"NET-TLS-001", "NET-TLS-002", "NET-TLS-003", "NET-TLS-004", "NET-TLS-005", "NET-TLS-006", "NET-TLS-007", "NET-TLS-008"} {
		rs := check.Get(id).Run(context.Background(), site("192.0.2.10"))
		if len(rs) != 1 || rs[0].Status != check.Incomplete {
			t.Errorf("%s, bound elsewhere: %+v", id, rs)
		}
		rs = check.Get(id).Run(context.Background(), site("*"))
		if len(rs) != 1 || rs[0].Status == check.Incomplete || rs[0].Status == check.Skip {
			t.Errorf("%s, on loopback too: %+v", id, rs)
		}
	}
}

// A name served only over plain HTTP must not be judged by the certificate
// another site serves on 443, and a second block on another address is said.
func TestTLSTargetsAreTheNamesServedOverTLS(t *testing.T) {
	f := fakeSockets(procTCP([2]string{"00000000", "01BB"}, [2]string{"00000000", "0050"}))
	f.Files["/etc/nginx/conf.d/a.conf"] = "server { listen 80; server_name plain.example.test; }\nserver { server_name plain.nolisten.test; }\n" +
		"server { listen 127.0.0.1:443 ssl; server_name a.example.test; }\nserver { listen 192.0.2.1:443 ssl; server_name a.example.test; }\n"
	got := map[string]check.Status{}
	for _, r := range check.Get("NET-TLS-002").Run(context.Background(), f) {
		got[r.Target] = r.Status
	}
	want := "a.example.test (another address) on port 443"
	for target := range got {
		if strings.HasPrefix(target, "plain.") {
			t.Errorf("a plain HTTP name was tried over TLS: %s", target)
		}
	}
	if len(got) != 2 || got[want] != check.Incomplete {
		t.Errorf("got %v", got)
	}
}
