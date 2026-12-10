package lab

import (
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/sys"
)

// Certificate lifetime, OCSP responder and key exchange group details for
// every TLS service earlier fixtures created (NET-TLS-002, NET-TLS-008,
// WEB-NGX-005, WEB-APA-007). The file name sorts last so it sees them all.

func init() { Register(tlsReviewVulnerable, tlsReviewHardened) }

// A 90 day certificate that names an OCSP responder, as a publicly trusted
// authority that still runs OCSP would issue.
func leafDetails(f *sys.Fake, hybrid bool) {
	for k, i := range f.TLSResp {
		if !strings.HasSuffix(k, "/1.3") || i.NotAfter.IsZero() {
			continue
		}
		i.NotBefore = i.NotAfter.Add(-90 * 24 * time.Hour)
		i.OCSPServers = []string{"http://ocsp.ca.example.test"}
		f.TLSResp[k] = i
		if hybrid && i.Version >= tls.VersionTLS13 {
			if f.TLSGroupResp == nil {
				f.TLSGroupResp = map[string]sys.TLSInfo{}
			}
			g := i
			g.Group = tls.X25519MLKEM768
			f.TLSGroupResp[strings.TrimSuffix(k, "1.3")+fmt.Sprint(uint16(tls.X25519MLKEM768))] = g
		}
	}
}

func tlsReviewVulnerable(f *sys.Fake) {
	// The admin panel already listening on port 10000 speaks TLS 1.3, but
	// only with classical key exchange groups (NET-TLS-008).
	f.TLSResp["10000/"+site+"/1.3"] = sys.TLSInfo{Version: tls.VersionTLS13, NotAfter: time.Now().Add(9 * 24 * time.Hour), Subject: site, DNSNames: []string{site}, SelfSigned: true, PublicKeyAlgorithm: "RSA", PublicKeyBits: 1024, SignatureAlgorithm: "SHA1-RSA"}
	leafDetails(f, false)
}

func tlsReviewHardened(f *sys.Fake) { leafDetails(f, true) }
