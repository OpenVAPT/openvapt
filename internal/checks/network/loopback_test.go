package network

import (
	"context"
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
