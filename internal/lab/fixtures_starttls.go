package lab

import (
	"crypto/tls"
	"fmt"
	"time"

	"github.com/openvapt/openvapt/internal/sys"
)

// Mail services on ports 25, 587, 143 and 110 for NET-MAIL-005 to 010. The
// file name sorts after fixtures_network.go, which sets the listening ports.

func init() { Register(mailVulnerable, mailHardened) }

func mailLeaf(days, bits int) sys.TLSInfo {
	end := time.Now().Add(time.Duration(days) * 24 * time.Hour)
	return sys.TLSInfo{Version: tls.VersionTLS12, NotBefore: end.Add(-90 * 24 * time.Hour), NotAfter: end, Subject: "mail.example.test", DNSNames: []string{"mail.example.test"},
		PublicKeyAlgorithm: "RSA", PublicKeyBits: bits, SignatureAlgorithm: "SHA256-RSA"}
}

func mailVulnerable(f *sys.Fake) {
	addSockets(f, "/proc/net/tcp", [2]string{"00000000", "0019"}, [2]string{"00000000", "024B"}, [2]string{"00000000", "008F"}, [2]string{"00000000", "006E"})
	f.StartTLSResp = map[string]sys.MailTLS{"110/" + site + "/1.3": {Login: sys.LoginOffered}}
	for _, port := range []string{"25", "587", "143"} {
		m := sys.MailTLS{TLSInfo: mailLeaf(-3, 1024), Login: sys.LoginOffered}
		f.StartTLSResp[port+"/"+site+"/1.3"] = m
		m.Version = tls.VersionTLS10
		f.StartTLSResp[port+"/"+site+"/1.0"] = m
		m.Version, m.Cipher = tls.VersionTLS12, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA
		f.StartTLSResp[port+"/"+site+"/"+fmt.Sprint(m.Cipher)] = m
	}
}

// The hardened server takes mail on 25 and submissions on 587. Its mailboxes
// are read over implicit TLS, so 143 and 110 are closed.
func mailHardened(f *sys.Fake) {
	addSockets(f, "/proc/net/tcp", [2]string{"00000000", "0019"}, [2]string{"00000000", "024B"})
	f.StartTLSResp = map[string]sys.MailTLS{}
	for _, port := range []string{"25", "587"} {
		m := sys.MailTLS{TLSInfo: mailLeaf(60, 3072), Login: sys.LoginRefused}
		m.Version = tls.VersionTLS13
		f.StartTLSResp[port+"/"+site+"/1.3"] = m
	}
}
