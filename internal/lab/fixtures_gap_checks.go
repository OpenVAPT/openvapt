package lab

import (
	"github.com/openvapt/openvapt/internal/sys"
)

// Kerberos and image layer checks. The vulnerable sudo version matches the
// lab snapshot's advisories; the hardened layer comes from a supported release.
func layerFixture(f *sys.Fake, release, version string) {
	base := "/var/lib/docker/overlay2/0123456789abcdef/diff"
	f.Files[base+"/etc/os-release"] = "ID=ubuntu\nVERSION_ID=\"" + release + "\"\nPRETTY_NAME=\"Ubuntu " + release + " LTS\"\n"
	f.Files[base+"/var/lib/dpkg/status"] = "Package: sudo\nStatus: install ok installed\nVersion: " + version + "\n"
}

func init() {
	Register(func(f *sys.Fake) {
		f.Files["/etc/krb5.conf"] = "[libdefaults]\n  allow_weak_crypto = true\n  permitted_enctypes = aes256-cts rc4-hmac\n"
		owned(f, "/etc/krb5.keytab", 0o644, 0, 0)
		layerFixture(f, "18.04", "1.8.21p2-3ubuntu1.4")
	}, func(f *sys.Fake) {
		f.Files["/etc/krb5.conf"] = "[libdefaults]\n  permitted_enctypes = aes256-cts-hmac-sha1-96\n"
		owned(f, "/etc/krb5.keytab", 0o600, 0, 0)
		layerFixture(f, "24.04", "1.9.15p5-3ubuntu5.24.04.1")
	})
}
