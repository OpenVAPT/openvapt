package redact

import (
	"math/rand"
	"strings"
	"testing"
	"time"
)

// M2: every input here leaked part of its secret before. No listed
// substring may survive, and the output must carry a REDACTED marker.
func TestAuditLeaksAreClosed(t *testing.T) {
	md5 := "5f4dcc3b5aa765d61d8327deb882cf99"
	hex64 := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	for _, c := range []struct {
		in      string
		secrets []string
	}{
		{`'password' => 'S3cretLaravel!',`, []string{"S3cretLaravel", "S3cret"}},
		{`"password" => "S3cretLaravel!"`, []string{"S3cretLaravel"}},
		{`DB_PASSWORD=my secret pass99`, []string{"my secret", "secret pass99", "pass99"}},
		{`DB_PASSWORD=p@ss,word1;tail9`, []string{"p@ss", "word1", "tail9"}},
		{`PASSWORD = 'it''s S3cret'`, []string{"it'", "S3cret"}},
		{`password="unterminated S3cret`, []string{"unterminated", "S3cret"}},
		{`password='unterminated S3cret, more`, []string{"S3cret", "more"}},
		{`pass phrase: openSesame9`, []string{"openSesame9"}},
		{`pass-phrase = open Sesame9`, []string{"Sesame9"}},
		{`GRANT ALL ON *.* TO 'u'@'%' IDENTIFIED BY 'Sup3rS3cret';`, []string{"Sup3rS3cret"}},
		{`CREATE USER 'u'@'%' IDENTIFIED WITH mysql_native_password BY 'Sup3r''S3cret';`, []string{"Sup3r", "S3cret"}},
		{`ALTER USER app IDENTIFIED BY Sup3rS3cret;`, []string{"Sup3rS3cret"}},
		{`app:Sup3rS3cret@tcp(127.0.0.1:3306)/db`, []string{"Sup3rS3cret"}},
		{`dsn = "app:Sup3r@S3cret@unix(/run/mysqld/mysqld.sock)/db"`, []string{"Sup3r", "S3cret"}},
		{`ENCRYPTION_KEY=` + hex64, []string{hex64, hex64[:20], hex64[40:]}},
		{`JWT_SIGNING_KEY=kq8Zr2 Lm9 xT4`, []string{"kq8Zr2", "Lm9", "xT4"}},
		{`SESSION_KEY=abc def;ghi`, []string{"abc def", "ghi"}},
		{`PSK="correct horse battery"`, []string{"correct", "horse", "battery"}},
		{`wpa_psk=0123456789abcdef0123`, []string{"0123456789abcdef0123"}},
		{`PresharedKey = kq8Zr2Lm9xT4kq8Zr2Lm9xT4kq8Zr2Lm9xT4kq8Zr2L=`, []string{"kq8Zr2Lm9xT4"}},
		{`Cookie: PHPSESSID=q1w2e3r4t5y6u7i8; theme=dark9`, []string{"q1w2e3r4t5y6u7i8", "dark9"}},
		{`Set-Cookie: session=AbC123xyz987; Path=/; HttpOnly`, []string{"AbC123xyz987"}},
		{`< set-cookie: sid=AbC123xyz987`, []string{"AbC123xyz987"}},
		{`redis-cli -a Sup3rS3cret ping`, []string{"Sup3rS3cret"}},
		{`redis-cli -h 127.0.0.1 --pass 'Sup3r S3cret' ping`, []string{"Sup3r", "S3cret"}},
		{`https://user:pa/ss@host/x`, []string{"pa/ss", "pa/", "ss@"}},
		{`git clone https://deploy:tok/en9/Zx@githost/repo.git`, []string{"tok/en9", "en9/Zx"}},
		{`token ya29.a0AfH6SMBx7exampleTokenValue_1234567890-abc`, []string{"a0AfH6SMBx7exampleTokenValue", "ya29."}},
		{`DO: dop_v1_` + hex64, []string{hex64, hex64[:16]}},
		{`MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj`, []string{"MIIEvQ", "BKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"}},
		{"key body:\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\nMzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\nend", []string{"MIIEvQ", "MzEfYyjiWA4R4", "GeurT8jNbvJZHtCSuYEvu"}},
		{`MIIEpAIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun`, []string{"MIIEpAIBAAKCAQEA", "LfVLPHCozMxH2Mo4"}},
		{`admin:` + md5, []string{md5, md5[:16]}},
		{`admin:Restricted Area:` + md5, []string{md5}},
		{`users table: bob:` + md5 + `, alice:` + strings.ToUpper(md5), []string{md5, strings.ToUpper(md5)}},
		{`found key 7Hq2Lx9PzR4mVn8Kd3Ws6Yt1Bc5Gf0JhQe2Uo7Xi in the file`, []string{"7Hq2Lx9PzR4mVn8Kd3Ws6Yt1Bc5Gf0JhQe2Uo7Xi"}},
		{`value ` + hex64 + ` was hard-coded`, []string{hex64}},
		{`https://example.test/cb?token=abc123&state=xyz`, []string{"abc123"}},
		{`Server=db;Password=p@ss word;Database=shop`, []string{"p@ss", "word;"}},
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
}

// M2: what a finding needs must stay readable around a masked value.
func TestRedactionKeepsTheSurroundings(t *testing.T) {
	for in, want := range map[string]string{
		`Set-Cookie: session=AbC123xyz987; Path=/; HttpOnly`:       `Set-Cookie: session=[REDACTED]; Path=/; HttpOnly`,
		`Cookie: PHPSESSID=q1w2e3r4t5y6u7i8; theme=dark9`:          `Cookie: PHPSESSID=[REDACTED]; theme=[REDACTED]`,
		`https://user:pa/ss@host/x`:                                `https://[REDACTED]@host/x`,
		`app:Sup3rS3cret@tcp(127.0.0.1:3306)/db`:                   `app:[REDACTED]@tcp(127.0.0.1:3306)/db`,
		`redis-cli -a Sup3rS3cret ping`:                            `redis-cli -a [REDACTED] ping`,
		`https://example.test/cb?token=abc123&state=xyz`:           `https://example.test/cb?token=[REDACTED]&state=xyz`,
		`Server=db;Password=p@ss word;Database=shop`:               `Server=db;Password=[REDACTED];Database=shop`,
		`GRANT ALL ON *.* TO 'u'@'%' IDENTIFIED BY 'Sup3rS3cret';`: `GRANT ALL ON *.* TO 'u'@'%' IDENTIFIED BY [REDACTED];`,
		`{"password": "hunter2", "user": "bob"}`:                   `{"password": [REDACTED], "user": "bob"}`,
		`admin:5f4dcc3b5aa765d61d8327deb882cf99`:                   `admin:[REDACTED HASH]`,
	} {
		if got := String(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

// M2: the wider grammar and the high-entropy fallback must not eat ordinary
// evidence: paths, versions, checksums, identifiers and setting values.
func TestOrdinaryEvidenceSurvives(t *testing.T) {
	sha256 := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	for _, s := range []string{
		"commit 0123456789abcdef0123456789abcdef01234567",
		"sha256:" + sha256,
		"SHA256 checksum " + sha256,
		sha256 + "  /usr/local/bin/openvapt",
		sha256 + " *openvapt_linux_amd64",
		"image nginx@sha256:" + sha256,
		"/var/lib/docker/overlay2/" + sha256 + "/merged",
		"/var/www/html/assets/app-" + sha256[:40] + ".js",
		"machine-id: 4c4c4544004d3510805ac7c04f4d5332",
		"md5sum d41d8cd98f00b204e9800998ecf8427e",
		"md5:d41d8cd98f00b204e9800998ecf8427e",
		"etag: \"d41d8cd98f00b204e9800998ecf8427e\"",
		"ssh host key SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8",
		"Content-Security-Policy: script-src 'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8='",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl deploy",
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7VJTUt9Us8cKjMzEfYyjiWA4R4M2bS1GB4t7NXp98C3SC6d root",
		"CVE-2024-6387 affects openssh-server 1:8.9p1-3ubuntu0.6",
		"linux-image-6.8.0-52-generic 6.8.0-52.53~22.04.1",
		"systemd-fsck@dev-disk-by\\x2duuid-3f2a9c1e\\x2d7b4d\\x2d4e2a\\x2d9c1e\\x2d7b4d4e2a9c1e.service",
		"root=UUID=3f2a9c1e-7b4d-4e2a-9c1e-7b4d4e2a9c1e ro quiet",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 and TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		"ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:kPSK:aNULL:!PSK:!SRP",
		"weak suites: NULL, EXPORT, PSK, SRP",
		"/usr/lib/python3/dist-packages/OpenSSL/SSL.py",
		"/home/User1/Projects/MyApp2/config/Settings/Production/Database.php",
		"/var/www/html/wp-content/plugins/WooCommerce-Gateway-2Checkout/includes/class-wc.php",
		"https://example.test/Some/Long/Path/With/Mixed123Case/AndMore456/index.html",
		"http://127.0.0.1:8080/users/bob@mailhost/profile",
		"https://example.test:8443/a?mail=bob@mailhost",
		"kubernetes-dashboard-metrics-scraper-5657497c4c-x2x9k",
		"Cookie: session lacks the HttpOnly attribute",
		"Set-Cookie without Secure: PHPSESSID",
		"password: no",
		"password = md5 # weak",
		"PASSWORD=true",
		"userPassword: none,",
		"password: disabled (default)",
		"The pass phrase is required",
		"all checks pass when the file is absent",
		"ssl_certificate_key /etc/ssl/private/site.key",
		"HostKey /etc/ssh/ssh_host_ed25519_key",
		"IDENTIFIED",
		"number 12345678901234567890123456789012345678901234567890",
		strings.Repeat("a", 64),
		"-----BEGIN CERTIFICATE-----",
	} {
		if out := String(s); out != s {
			t.Errorf("ordinary evidence changed:\n in %q\nout %q", s, out)
		}
	}
}

// grammars plant one secret into every shape the redactor claims to cover.
var grammars = []func(sec string) string{
	func(s string) string { return "DB_PASSWORD=" + s },
	func(s string) string { return "db_password: " + s },
	func(s string) string { return "'password' => '" + strings.ReplaceAll(s, "'", "''") + "'," },
	func(s string) string {
		return `"api_key": "` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	},
	func(s string) string { return "PASSWORD = '" + strings.ReplaceAll(s, "'", "''") + "'" },
	func(s string) string { return `password="` + strings.ReplaceAll(s, `"`, "") },
	func(s string) string { return "pass phrase: " + s },
	func(s string) string { return "ENCRYPTION_KEY=" + s },
	func(s string) string { return "JWT_SIGNING_KEY = " + s },
	func(s string) string { return "SESSION_KEY=" + s + " # set by deploy" },
	func(s string) string { return `PSK="` + strings.ReplaceAll(s, `"`, "") + `"` },
	func(s string) string { return "IDENTIFIED BY '" + strings.ReplaceAll(s, "'", "''") + "';" },
	func(s string) string { return "Cookie: PHPSESSID=" + strings.NewReplacer(";", "", " ", "").Replace(s) },
	func(s string) string {
		return "Set-Cookie: session=" + strings.NewReplacer(";", "", " ", "").Replace(s) + "; Path=/"
	},
	func(s string) string { return "redis-cli -a '" + strings.ReplaceAll(s, "'", "") + "' ping" },
	func(s string) string {
		return "app:" + strings.NewReplacer(" ", "", "'", "", `"`, "").Replace(s) + "@tcp(127.0.0.1:3306)/db"
	},
	func(s string) string {
		return "https://user:x" + strings.NewReplacer(" ", "", "'", "", `"`, "", "<", "", ">", "").Replace(s) + "@host.example.test/x"
	},
	func(s string) string {
		return "requirepass " + strings.NewReplacer(" ", "", ",", "", ";", "", "}", "").Replace(s)
	},
}

// secretAlphabet holds the characters that broke the old value pattern:
// spaces, commas, semicolons, quotes, @, / and = inside a password.
const secretAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789 ,;@/=:'\"!#$%&*+-_.~|"

func randomSecret(r *rand.Rand) string {
	n := 10 + r.Intn(24)
	b := make([]byte, n)
	for i := range b {
		b[i] = secretAlphabet[r.Intn(len(secretAlphabet))]
	}
	// Edges are alphanumeric and the middle keeps a marker, so the secret
	// is never trimmed away or mistaken for a setting value.
	b[0], b[n-1] = 'Q', '7'
	copy(b[3:], "Zq9")
	return string(b)
}

// survives reports whether any four-character window of the secret that
// could only have come from the secret is still in the output.
func survives(out, in, sec string) string {
	for i := 0; i+4 <= len(sec); i++ {
		w := sec[i : i+4]
		if strings.Contains(out, w) && strings.Count(in, w) == strings.Count(sec, w) && !strings.Contains("[REDACTED]", w) {
			return w
		}
	}
	return ""
}

// M2 property: a random secret planted in each grammar never survives, not
// even four characters of it.
func TestPlantedSecretsNeverSurvive(t *testing.T) {
	r := rand.New(rand.NewSource(20261209))
	for round := 0; round < 400; round++ {
		sec := randomSecret(r)
		for gi, g := range grammars {
			in := g(sec)
			out := String(in)
			if w := survives(out, in, strings.NewReplacer("''", "'", `\"`, `"`, `\\`, `\`).Replace(sec)); w != "" && strings.Contains(sec, w) {
				t.Fatalf("grammar %d: %q of the secret survived\n in %q\nout %q", gi, w, in, out)
			}
		}
	}
}

// The same property as a fuzz target, for arbitrary secrets.
func FuzzPlantedSecret(f *testing.F) {
	for _, s := range []string{"S3cretLaravel!", "my secret pass99", "p@ss,word1;tail9", "it's S3cret", "pa/ss", "a=b&c=d", `x"y'z`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, sec string) {
		if sec == "" {
			t.Skip()
		}
		if q := strings.TrimLeft(strings.TrimPrefix(sec, ">"), " "); q == "" || q[0] == '\'' || q[0] == '"' {
			t.Skip() // a value that opens with a quote (also after =>) is read as a quoted one
		}
		if len(sec) < 8 || len(sec) > 200 || strings.ContainsAny(sec, "\r\n\x00\\") || strings.TrimSpace(sec) != sec || strings.Contains(sec, "REDACTED") {
			t.Skip()
		}
		for _, c := range sec {
			if c < 0x20 || c > 0x7e {
				t.Skip()
			}
		}
		if w := strings.ToLower(strings.Fields(strings.TrimPrefix(sec, ">") + " x")[0]); harmless[strings.TrimRight(w, ".,;:!?)}")] || descriptors[strings.TrimRight(w, ".,;:!?)}")] || connectors[strings.TrimRight(w, ".,;:!?)}")] {
			t.Skip() // "no", "required", "is ...": a setting value or prose, by design
		}
		for gi, g := range grammars[:12] {
			in := g(sec)
			out := String(in)
			for i := 0; i+8 <= len(sec); i++ {
				if w := sec[i : i+8]; len(strings.Trim(w, " >")) >= 6 && strings.Contains(out, w) && !strings.Contains(strings.Replace(in, sec, "", 1), w) {
					t.Fatalf("grammar %d: %q survived\n in %q\nout %q", gi, w, in, out)
				}
			}
		}
	})
}

// M2: redaction stays linear. For inputs built to make a backtracking or
// rescanning matcher crawl, doubling the input must not come near to
// quadrupling the time. Go's regexp engine is linear by construction; this
// guards the hand-written scanners.
func TestRedactionIsLinear(t *testing.T) {
	shapes := map[string]func(n int) string{
		"quotes":      func(n int) string { return "password=" + strings.Repeat(`"\`, n) },
		"doubled":     func(n int) string { return "PASSWORD = '" + strings.Repeat("''", n) },
		"keys":        func(n int) string { return strings.Repeat("password=", n) },
		"harmless":    func(n int) string { return strings.Repeat("password=no, ", n) },
		"prose":       func(n int) string { return strings.Repeat("password is the ", n) + "required" },
		"urls":        func(n int) string { return strings.Repeat("https://a:b/", n) },
		"cookies":     func(n int) string { return "Cookie: " + strings.Repeat("a=b;", n) },
		"base64":      func(n int) string { return strings.Repeat("aB3", n) },
		"hex runs":    func(n int) string { return strings.Repeat("0123456789abcdef0123456789abcdef.", n/8) },
		"identified":  func(n int) string { return strings.Repeat("identified by '", n/4) },
		"colon chain": func(n int) string { return strings.Repeat("a:b:", n) },
	}
	timeOf := func(in string) time.Duration {
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			out := String(in)
			if d := time.Since(start); d < best {
				best = d
			}
			if len(out) > 320 {
				t.Fatalf("output not truncated: %d bytes", len(out))
			}
		}
		return best
	}
	for name, mk := range shapes {
		// Four times the input: linear is about 4x, quadratic about 16x. A
		// busy machine can slow one measurement, never make a quadratic
		// one linear, so it is repeated before it counts as a failure.
		var small, large time.Duration
		linear := false
		for try := 0; try < 5 && !linear; try++ {
			small, large = timeOf(mk(4000)), timeOf(mk(16000))
			linear = large <= 9*small || large <= 200*time.Millisecond
		}
		if !linear {
			t.Errorf("%s: 4x input took %s against %s; not linear", name, large, small)
		}
	}
}
