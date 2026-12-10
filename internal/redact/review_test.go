package redact

import (
	"strings"
	"testing"
	"time"
)

// Review 2026-12-09, items 1 and 2: evidence that is the finding itself must
// come out unchanged: paths, digests, identifiers, web server directives
// that name a target, PAM and nsswitch lines, and the sentences the checks
// write about passwords.
func TestReviewKeepTable(t *testing.T) {
	sha256 := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	other := "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
	for _, s := range []string{
		// Paths and identifiers.
		"/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
		"/var/lib/docker/containers/" + sha256 + "/config.v2.json",
		"/var/www/site/wp-content/cache/min/1/AbCdEf0123456789AbCdEf0123456789xYz.js",
		"/home/deploy/releases/20240101120000/node_modules/.pnpm/Lodash4x17x21Abcdef0123456789Xyz/package.json",
		"/usr/lib/x86_64-linux-gnu/security/pam_systemd_home.so is missing from /etc/pam.d/common-auth",
		"/Users/Alice/Library/ApplicationSupport/Code/User/globalStorage/Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0/state",
		"UUID=3e6be9de-8139-11d1-9106-a43f08d823a6 / ext4 defaults 0 1",
		"dm-uuid-CRYPT-LUKS2-3E6BE9DE813911D19106A43F08D823A6-root",
		"Volume-3E6BE9DE-8139-11D1-9106-A43F08D823A6-Backup2024aB",
		// Digests as checks and tools print them.
		"/usr/bin/sudo has SHA-256 " + sha256,
		"SHA-512 " + sha256 + other,
		"sha-1 5efb1d8e6fab412f5479c47b553e0a713d54ac1f",
		"file hash " + sha256 + " differs",
		"expected " + sha256 + ", got " + other,
		"checksum mismatch (expected " + sha256 + ", got " + other + ")",
		sha256 + "  /usr/bin/sudo",
		"sha256:" + sha256,
		"suppressed by .openvapt-suppress (sha256 " + sha256 + ", 3 active entries)",
		"Key fingerprint: " + sha256,
		"SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8 root@host (ED25519)",
		"MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48",
		"certificate fingerprint 5E:FB:1D:8E:6F:AB:41:2F:54:79:C4:7B:55:3E:0A:71:3D:54:AC:1F",
		// Versions, advisories and addresses.
		"CVE-2024-6387 (regreSSHion) affects openssh-server 1:9.6p1-3ubuntu13",
		"openssl 3.0.2-0ubuntu1.15 is older than 3.0.2-0ubuntu1.18",
		"npm lodash 4.17.20 < 4.17.21 (GHSA-35jh-r3h4-6jhm)",
		"listening on [2001:db8:85a3::8a2e:370:7334]:443 and fe80::1ff:fe23:4567:890a%eth0",
		// Directives that name where requests go.
		"proxy_pass http://127.0.0.1:8080;",
		"    proxy_pass http://backend_pool/api/;",
		"fastcgi_pass unix:/run/php/php8.3-fpm.sock;",
		"uwsgi_pass 127.0.0.1:3031;",
		"grpc_pass grpc://127.0.0.1:50051;",
		"ProxyPass /app http://127.0.0.1:3000/",
		"ProxyPassReverse /app http://127.0.0.1:3000/",
		"proxy_cache_bypass $http_upgrade;",
		// PAM, nsswitch and SASL lines.
		"password [success=1 default=ignore] pam_unix.so obscure sha512 remember=5",
		"password requisite pam_pwquality.so retry=3 minlen=14",
		"passwd: files systemd",
		"passwd:         compat sss [NOTFOUND=return]",
		"auth: PLAIN LOGIN",
		// Sentences the checks write.
		"/etc/sudoers: Defaults !authenticate (no password is asked)",
		"!authenticate: sudo asks for no password (Defaults:deploy) in /etc/sudoers.d/90-deploy",
		"!authenticate: sudo asks for no password in /etc/sudoers.d/90-deploy",
		"rescue.service does not start sulogin, so its root shell asks for no password",
		"Open WebUI runs with its login turned off (the WEBUI_AUTH variable is false)",
		"Rescue and emergency mode ask for the root password and Ctrl+Alt+Del is masked",
		"GRUB only carries the stock password template; no password is set in user.cfg",
		"/etc/snmp/snmpd.conf: rocommunity uses the default community name public",
		"rocommunity public",
		"no SNMP v1 or v2c community is defined",
		"Defaults rootpw",
		// Read-back review 2026-12-09.
		"secret_key_base is read from the environment",
		"password-auth includes pam_unix.so nullok",
		"/etc/pam.d/system-auth: auth sufficient pam_unix.so nullok",
		"com2sec notConfigUser default public",
		"com2sec is not configured",
		"trapsink is not configured",
		"trapsink 10.0.0.1 public",
		"createUser lines with SHA passphrases are stored in plain text",
		"createUser snmpuser SHA is weaker than SHA-256",
		"--pin is required to log in",
		"pkcs11-tool --login --pin --so-pin",
		"user-pin is 4 digits long",
		"gpg --pinentry-mode loopback",
		`Public-Key-Pins: pin-sha256="d6qzRu9zOECb90Uez27xWltNsj0e1Md7GkYYkVoZWmM="; max-age=5184000`,
		`pin-sha256="base64+hash/abc="`,
		"the certificate is pinned to 2 keys",
		"Pin: release a=stable",
		"Pin-Priority: 990",
		"pin 4 is used",
		"openssl s_client -connect 127.0.0.1:443 -tls1_2",
		"curl -k https://example.test/",
	} {
		if out := String(s); out != s {
			t.Errorf("over-redacted\n   in: %q\n  out: %q", s, out)
		}
	}
}

// Review 2026-12-09, item 3: forms that leaked. No listed part may survive.
func TestReviewLeakTable(t *testing.T) {
	for _, c := range []struct {
		in      string
		secrets []string
	}{
		{`$cfg['Servers'][$i]['password'] = 'hunter2x';`, []string{"hunter2x"}},
		{`$config['db']['password']="hunter2x";`, []string{"hunter2x"}},
		{`$cfg['blowfish_secret'] = 'aVeryLongRandomBlowfishSecret32ch';`, []string{"aVeryLong", "Secret32ch"}},
		{`os.environ['DB_PASSWORD'] = 'hunter2x'`, []string{"hunter2x"}},
		{`config["api_key"] = "abc123def"`, []string{"abc123def"}},
		{`rootpw secretplain`, []string{"secretplain"}},
		{`olcRootPW: plaintextpw`, []string{"plaintextpw"}},
		{`bindpw: mybindpw1`, []string{"mybindpw1"}},
		{`pw=hunter2x`, []string{"hunter2x"}},
		{`passcode=123456`, []string{"123456"}},
		{`password bgpsecretword`, []string{"bgpsecretword"}},
		{` neighbor 10.0.0.1 password bgpS3cret`, []string{"bgpS3cret"}},
		{`snmp rocommunity mycommunity1`, []string{"mycommunity1"}},
		{`rocommunity mycommunity1`, []string{"mycommunity1"}},
		{`rwcommunity6 s3cretCommunity fd00::/8`, []string{"s3cretCommunity"}},
		{`community public123`, []string{"public123"}},
		{`snmp-server community corpsecret RO`, []string{"corpsecret"}},
		{`useradd -p hunter2x bob`, []string{"hunter2x"}},
		{`usermod --password=hunter2x bob`, []string{"hunter2x"}},
		{`echo "root:hunter2x" | chpasswd`, []string{"hunter2x"}},
		{`echo root:hunter2x | sudo chpasswd`, []string{"hunter2x"}},
		{`htpasswd -b /etc/x admin hunter2x`, []string{"hunter2x"}},
		{`WEBHOOK=https://discord.com/api/webhooks/123456789012345678/abcDEF123-xyz_abcDEF123xyzabcDEF123xyzabcDEF123xyzabcDEF123xyzabcDEF1`, []string{"abcDEF123-xyz", "xyzabcDEF1"}},
		{`url: https://discordapp.com/api/v10/webhooks/123456789012345678/abcDEF123-xyz_abcDEF123`, []string{"abcDEF123"}},
		{`(the password is hunter2x) and more`, []string{"hunter2x"}},
		// Base64 with slashes in it is still key material, not a path.
		{`found wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY in the file`, []string{"wJalrXUtnFEMI", "bPxRfiCY"}},
		{`value /9j4AAQSkZJRgABAQ7Hq2Lx9PzR4mVn8Kd3Ws6Yt1Bc5 was hard-coded`, []string{"SkZJRgABAQ7Hq2"}},
		{`proxy_pass http://app:hunter2x@127.0.0.1:8080;`, []string{"hunter2x"}},
		// Read-back review 2026-12-09.
		{`com2sec notConfigUser default s3cretComm`, []string{"s3cretComm"}},
		{`/etc/snmp/snmpd.conf: com2sec  notConfigUser  default  plaincommunity`, []string{"plaincommunity"}},
		{`com2sec6 -Cn ctx local fd00::/8 s3cretComm`, []string{"s3cretComm"}},
		{`secret_key_base is swordfish`, []string{"swordfish"}},
		{`secret_key_base is 0123456789abcdef and more words`, []string{"0123456789abcdef"}},
		{`openssl enc -aes-256-cbc -k Hunter2pw -in f`, []string{"Hunter2pw"}},
		{`openssl enc -aes-256-cbc -K 0123456789ABCDEF0123 -iv 00`, []string{"0123456789ABCDEF0123"}},
		{`openssl enc -aes-256-cbc -pass pass:Hunter2pw -in f`, []string{"Hunter2pw"}},
		{`openssl pkcs12 -passin pass:Hunter2pw -passout pass:Other9x`, []string{"Hunter2pw", "Other9x"}},
		{`createUser snmpuser SHA authPassw0rd AES privPassw0rd`, []string{"authPassw0rd", "privPassw0rd"}},
		{`createUser -e 0x8000000001 snmpuser SHA-256 "auth pass phrase" AES-256 "priv pass phrase"`, []string{"auth pass", "priv pass", "phrase"}},
		{`/etc/snmp/snmpd.conf: createUser admin MD5 authOnly99`, []string{"authOnly99"}},
		{`createUser admin SHA -m 0x1234abcd5678 AES -m 0x9876fedc5432`, []string{"1234abcd5678", "9876fedc5432"}},
		{`trapsink 10.0.0.1 tr4pComm`, []string{"tr4pComm"}},
		{`trap2sink 10.0.0.1:162 tr4pComm`, []string{"tr4pComm"}},
		{`informsink monitor.example.test tr4pComm 162`, []string{"tr4pComm"}},
		{`so-pin 12345678`, []string{"12345678"}},
		{`user-pin 1234`, []string{"1234"}},
		{`pkcs11-tool --login --pin 1234 --so-pin 87654321`, []string{"1234", "87654321"}},
		{`softhsm2-util --init-token --slot 0 --so-pin 12345678 --pin s3cretPin`, []string{"12345678", "s3cretPin"}},
		{`pkcs11-tool --change-pin --pin=1234 --new-pin "5678"`, []string{"1234", "5678"}},
		{`pin = 4321`, []string{"4321"}},
		{`PIN=123456`, []string{"123456"}},
		{`user_pin: "0000"`, []string{"0000"}},
	} {
		out := String(c.in)
		if !strings.Contains(out, "REDACTED") {
			t.Errorf("not marked: %q -> %q", c.in, out)
		}
		for _, sec := range c.secrets {
			if strings.Contains(out, sec) {
				t.Errorf("secret part %q survived: %q -> %q", sec, c.in, out)
			}
		}
	}
	// What surrounds the value stays readable.
	for in, want := range map[string]string{
		`useradd -p hunter2x bob`:                               `useradd -p [REDACTED] bob`,
		`echo "root:hunter2x" | chpasswd`:                       `echo "root:[REDACTED]" | chpasswd`,
		`(the password is hunter2x) and more`:                   `(the password is [REDACTED]) and more`,
		`rwcommunity6 s3cretCommunity fd00::/8`:                 `rwcommunity6 [REDACTED] fd00::/8`,
		`createUser snmpuser SHA authPassw0rd AES privPassw0rd`: `createUser snmpuser SHA [REDACTED] AES [REDACTED]`,
		`informsink 10.0.0.1 tr4pComm 162`:                      `informsink 10.0.0.1 [REDACTED] 162`,
		`pkcs11-tool --login --pin 1234 -O`:                     `pkcs11-tool --login --pin [REDACTED] -O`,
		`so-pin 12345678`:                                       `so-pin [REDACTED]`,
		`$config['db']['password']="hunter2x";`:                 `$config['db']['password']=[REDACTED];`,
		`https://discord.com/api/webhooks/12345/aB`:             `https://discord.com/api/webhooks/12345/[REDACTED]`,
	} {
		if got := String(in); got != want {
			t.Errorf("String(%q) = %q, want %q", in, got, want)
		}
	}
}

// Review 2026-12-09: a 1 MiB line built to make each scanner rescan must
// still be handled in time that grows with its size. The bound is generous
// (a slow CI runner with the race detector takes a few seconds per line); a
// quadratic scanner takes minutes.
func TestOneMebibyteAdversarialLines(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	n := adversarialSize // 1 MiB; 64 KiB under the race detector
	for name, line := range map[string]string{
		"keys":       strings.Repeat("password=", n/9),
		"prose":      strings.Repeat("password ", n/9),
		"brackets":   strings.Repeat("['password']", n/12),
		"quote":      `password="` + strings.Repeat(`\"`, n/2),
		"paths":      strings.Repeat("/aB3/usr", n/8),
		"slashes":    strings.Repeat("aB3/", n/4),
		"uuids":      strings.Repeat("3e6be9de-8139-11d1-9106-a43f08d823a6-", n/37),
		"hex":        strings.Repeat("0123456789abcdef ", n/17),
		"expected":   strings.Repeat("expected ", n/9),
		"community":  strings.Repeat("rocommunity ", n/12),
		"communityN": strings.Repeat("community\n", n/10),
		"passwd":     strings.Repeat("passwd: files ", n/14),
		"chpasswd":   strings.Repeat("a:b ", n/4) + "| chpasswd",
		"useradd":    strings.Repeat("useradd ", n/8),
		"htpasswd":   strings.Repeat("htpasswd -b ", n/12),
		"discord":    strings.Repeat("discord.com/api/webhooks/", n/25),
		"parens":     "password is " + strings.Repeat("(", n),
		"pw":         strings.Repeat("a_", n/2) + "pw",
	} {
		start := time.Now()
		out := String(line)
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("%s: %s for %d bytes", name, d, n)
		}
		if len(out) > 320 {
			t.Errorf("%s: output not truncated: %d bytes", name, len(out))
		}
	}
}

// The third read-back round: an option name is not the value of the option
// before it, a quoted PIN is masked whole, and the SNMP client options that
// carry a community or a passphrase are masked.
func TestOptionValuesThirdReadBack(t *testing.T) {
	for in, want := range map[string]string{
		"softhsm2-util --init-token --so-pin 12345678":                                                     "softhsm2-util --init-token --so-pin [REDACTED]",
		"softhsm2-util --init-token --slot 0 --label x --so-pin 12345678 --pin 1234":                       "softhsm2-util --init-token --slot 0 --label x --so-pin [REDACTED] --pin [REDACTED]",
		`pkcs11-tool --login --pin "12 34" --sign`:                                                         `pkcs11-tool --login --pin "[REDACTED]" --sign`,
		`pkcs11-tool --pin='ab cd' -O`:                                                                     `pkcs11-tool --pin='[REDACTED]' -O`,
		`pkcs11-tool --pin "1234`:                                                                          `pkcs11-tool --pin "[REDACTED]`,
		"pkcs11-tool --pin 1234 --so-pin=87654321":                                                         "pkcs11-tool --pin [REDACTED] --so-pin=[REDACTED]",
		"snmpget -v2c -c s3cretComm 127.0.0.1 sysDescr.0":                                                  "snmpget -v2c -c [REDACTED] 127.0.0.1 sysDescr.0",
		"/usr/bin/snmpwalk -v3 -u admin -l authPriv -a SHA -A authpass123 -x AES -X privpass456 127.0.0.1": "/usr/bin/snmpwalk -v3 -u admin -l authPriv -a SHA -A [REDACTED] -x AES -X [REDACTED] 127.0.0.1",
		"snmpwalk -v3 -A mypassword -x AES -X 'two words' 127.0.0.1":                                       "snmpwalk -v3 -A [REDACTED] -x AES -X '[REDACTED]' 127.0.0.1",
		"trapsess -v 2c -c trapComm 127.0.0.1":                                                             "trapsess -v 2c -c [REDACTED] 127.0.0.1",
		"/etc/snmp/snmpd.conf: trapsess -v 3 -u ops -A longauthphrase 127.0.0.1":                           "/etc/snmp/snmpd.conf: trapsess -v 3 -u ops -A [REDACTED] 127.0.0.1",
		"gcc -c a.c\nsnmpget -c hidden1 host\ntar -A x.tar":                                                "gcc -c a.c\nsnmpget -c [REDACTED] host\ntar -A x.tar",
	} {
		if got := String(in); got != want {
			t.Errorf("String(%q)\n got  %q\n want %q", in, got, want)
		}
	}
}
