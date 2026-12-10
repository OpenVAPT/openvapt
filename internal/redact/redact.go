// Package redact removes secrets from evidence before it is written into a
// report. Reports are meant to be shared with colleagues, so they are
// designed never to carry passwords, keys or tokens even when a check quotes
// a config line.
package redact

import (
	"regexp"
	"strings"
)

// Quoted values honour backslash escapes, so `"pa\"ss"` is one value.
const (
	dq     = `"(?:[^"\\]|\\.)*"`
	sq     = `'(?:[^'\\]|\\.)*'`
	secret = `pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth|credential|salt` // #nosec G101 -- key-name pattern used to find and redact secrets, not a credential
)

var rules = []struct {
	re   *regexp.Regexp
	repl string
}{
	// PEM private key blocks, complete or truncated (no END line).
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), `[REDACTED PRIVATE KEY]`},
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*`), `[REDACTED PRIVATE KEY]`},
	// OpenPGP secret key blocks, complete or truncated.
	{regexp.MustCompile(`-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?(?:-----END PGP PRIVATE KEY BLOCK-----|$)`), `[REDACTED PRIVATE KEY]`},
	// PuTTY .ppk files: everything from the private part onwards.
	{regexp.MustCompile(`Private-Lines:[\s\S]*`), `[REDACTED PRIVATE KEY]`},
	{regexp.MustCompile(`(PuTTY-User-Key-File-\d+:)[\s\S]*`), `$1 [REDACTED PRIVATE KEY]`},
	// OpenSSH private key body without its BEGIN line ("openssh-key-v1" in base64).
	{regexp.MustCompile(`b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=]*`), `[REDACTED PRIVATE KEY]`},
	// A PEM private key body without its BEGIN line: the base64 of the DER
	// header of a PKCS#8 or PKCS#1 RSA key, a SEC1 or PKCS#8 EC key or a PKCS#8
	// Ed25519 key, with any further base64 lines.
	{regexp.MustCompile(`\b(?:MII[A-Za-z0-9+/]{3}IBA(?:DANBgkqhkiG9w0BAQ|AK)|MHcCAQEE|MIGHAgEAMBMGByqGSM49|MC4CAQAwBQYDK2Vw)[A-Za-z0-9+/=]{8,}(?:\r?\n[A-Za-z0-9+/=]{16,})*`), `[REDACTED PRIVATE KEY]`},
	// SQL: IDENTIFIED BY 'password', IDENTIFIED BY PASSWORD 'hash' and
	// IDENTIFIED WITH plugin BY or AS 'value'. '' is a quote inside the value.
	{regexp.MustCompile(`(?i)(\bidentified\s+(?:with\s+\S+\s+)?(?:by|as)\s+(?:password\s+)?)(?:'(?:[^'\\\n]|\\.|'')*'?|"(?:[^"\\\n]|\\.|"")*"?|[^\s;]+)`), `$1[REDACTED]`},
	// Go database DSN: user:password@tcp(host:port)/db.
	{regexp.MustCompile(`(^|[\s'"=(])([A-Za-z0-9._-]+):[^\s'"]+@((?:tcp[46]?|unix)\()`), `$1$2:[REDACTED]@$3`},
	// redis-cli -a password and --pass password.
	{regexp.MustCompile(`(\bredis-cli\b[^\n]*?\s(?:-a|--pass)(?:\s+|=))(?:'[^']*'|"[^"]*"|[^\s'"]+)`), `$1[REDACTED]`},
	// mysql, mysqldump and mysqladmin with the password glued to -p (-pSecret).
	{regexp.MustCompile(`(\bmysql(?:dump|admin)?\b[^\n]*?\s-p)(?:'[^']*'|"[^"]*"|[^\s'"]+)`), `$1[REDACTED]`},
	// sshpass -p <password>: mask the value, keep the flag.
	{regexp.MustCompile(`(\bsshpass\b[^\n]*?\s-p\s*)(?:'[^']*'|"[^"]*"|[^\s'"]+)`), `$1[REDACTED]`},
	// useradd and usermod -p <password or hash>.
	{regexp.MustCompile(`(\buser(?:add|mod)\b[^\n]*?\s(?:-p|--password)(?:\s+|=))(?:'[^']*'|"[^"]*"|[^\s'"]+)`), `$1[REDACTED]`},
	// echo "user:password" | chpasswd.
	{regexp.MustCompile(`((?:^|[\s'"])[A-Za-z0-9._-]+:)[^\s'"|]+(['"]?\s*\|\s*(?:sudo\s+)?chpasswd\b)`), `$1[REDACTED]$2`},
	// htpasswd -b file user password.
	{regexp.MustCompile(`(\bhtpasswd\s+-[A-Za-z]*b[A-Za-z]*\s+\S+\s+\S+\s+)\S+`), `$1[REDACTED]`},
	// curl -u user:password and --user user:password.
	{regexp.MustCompile(`((?:^|\s)(?:-u|--user)(?:\s+|=)['"]?[^\s:'"]+:)[^\s'"]+`), `$1[REDACTED]`},
	// Postfix lookup tables with inline credentials: static:user:password.
	{regexp.MustCompile(`(?i)(_maps\s*=\s*static:)\S+`), `$1[REDACTED]`},
	// Laravel style keys: base64:<key material>.
	{regexp.MustCompile(`\bbase64:[A-Za-z0-9+/]{16,}={0,2}`), `base64:[REDACTED]`},
	// Azure storage connection strings and shared access signatures.
	{regexp.MustCompile(`(?i)\b((?:Shared)?Access(?:Key|Signature)\s*=\s*)[^;\s"']+`), `$1[REDACTED]`},
	{regexp.MustCompile(`(?i)\b(AccountKey\s*=\s*)[^;\s"']+`), `$1[REDACTED]`},
	{regexp.MustCompile(`([?&;\s]sig=)[^&;\s"']+`), `$1[REDACTED]`},
	// PHP define('DB_PASSWORD', 'value');
	{regexp.MustCompile(`(?i)(define\s*\(\s*['"][^'"]*(?:` + secret + `|key)[^'"]*['"]\s*,\s*)(` + dq + `|` + sq + `)`), `$1'[REDACTED]'`},
	// XML elements: <password>value</password>
	{regexp.MustCompile(`(?i)(<[A-Za-z0-9_:.-]*(?:` + secret + `)[A-Za-z0-9_:.-]*(?:\s[^>]*)?>)[^<]*`), `$1[REDACTED]`},
	// HTTP Authorization headers and bare bearer tokens. The value must look
	// like a credential: a scheme word followed by a token, a token holding a
	// digit or a base64 / token symbol, or sixteen or more bare letters.
	// "authorization = disabled" (MongoDB) is a setting and stays readable.
	{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization["']?\s*[:=]\s*["']?)(?:(?:bearer|basic|digest|token|negotiate)\s+[^\s"']+|[A-Za-z]{16,}|[A-Za-z]*[0-9+/=._~-][^\s"']*)`), `$1[REDACTED]`},
	{regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/-]+=*`), `Bearer [REDACTED]`},
	// URLs with embedded credentials: everything up to the last @ before the host.
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s?#]*@`), `$1[REDACTED]@`},
	// user:password@host without a scheme.
	{regexp.MustCompile(`(^|[\s'"=(])([A-Za-z0-9._-]+):[^\s:@/'"]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|localhost)\b`), `$1$2:[REDACTED]@$3`},
	// Slack incoming webhook URLs: the path is the credential.
	// Anchored at a token boundary (start of text, whitespace, quote, = or
	// a URL scheme), so only the real Slack host matches, never a longer name.
	{regexp.MustCompile(`(^|[\s'"=(<]|https?://)hooks\.slack\.com/(services|workflows|triggers)/[A-Za-z0-9/_-]+`), `${1}hooks.slack.com/$2/[REDACTED]`},
	// Discord webhook URLs: the last path segment is the credential.
	{regexp.MustCompile(`(?i)(\bdiscord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/)[A-Za-z0-9._-]+`), `$1[REDACTED]`},
	// Well-known token shapes.
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), `[REDACTED AWS KEY]`},
	// A 40 character AWS secret access key next to its access key id.
	{regexp.MustCompile(`(\[REDACTED AWS KEY\][\s,:;=|"']+)[A-Za-z0-9/+=]{40}`), `$1[REDACTED AWS SECRET]`},
	{regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), `[REDACTED NPM TOKEN]`},
	{regexp.MustCompile(`\bglsa_[A-Za-z0-9_]{32,}`), `[REDACTED GRAFANA TOKEN]`},
	{regexp.MustCompile(`\bglc_[A-Za-z0-9+/=_-]{32,}`), `[REDACTED GRAFANA TOKEN]`},
	{regexp.MustCompile(`\beyJrIjoi[A-Za-z0-9+/=]{20,}`), `[REDACTED GRAFANA TOKEN]`},
	{regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`), `[REDACTED SENDGRID KEY]`},
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}`), `[REDACTED GITHUB TOKEN]`},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}`), `[REDACTED GITHUB TOKEN]`},
	{regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`), `[REDACTED GITLAB TOKEN]`},
	{regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`), `[REDACTED SLACK TOKEN]`},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`), `[REDACTED GOOGLE KEY]`},
	// Google OAuth access tokens and DigitalOcean tokens.
	{regexp.MustCompile(`\bya29\.[A-Za-z0-9._-]{20,}`), `[REDACTED GOOGLE TOKEN]`},
	{regexp.MustCompile(`\bdo[opr]_v1_[A-Fa-f0-9]{32,}`), `[REDACTED DIGITALOCEAN TOKEN]`},
	{regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{16,}`), `[REDACTED API KEY]`},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`), `[REDACTED API KEY]`},
	{regexp.MustCompile(`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}`), `[REDACTED STRIPE KEY]`},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), `[REDACTED JWT]`},
	// Password hashes: modular crypt ($id$...), LDAP style ({SSHA}...), and
	// traditional 13 character DES crypt in the second field of a shadow line.
	{regexp.MustCompile(`\$(?:1|2[abxy]?|5|6|y|gy|7|sha1|md5|apr1|argon2(?:id|i|d)|scrypt|pbkdf2[A-Za-z0-9_-]*)\$[^\s:'"]+`), `[REDACTED HASH]`},
	{regexp.MustCompile(`(?i)\{(?:SSHA|SHA|SMD5|MD5|CRYPT|SSHA256|SSHA384|SSHA512|SHA256|SHA384|SHA512|PBKDF2[A-Z0-9_-]*|ARGON2)\}[A-Za-z0-9+/=.$_-]+`), `[REDACTED HASH]`},
	{regexp.MustCompile(`(?m)^([a-z_][a-z0-9_.-]*\$?):[./0-9A-Za-z]{13}:`), `$1:[REDACTED HASH]:`},
	// openssl command lines: -k <password> and -K <raw key in hex>. The
	// -pass, -passin and -passout forms are covered by the key rules below.
	{regexp.MustCompile(`(?i)(\bopenssl\b[^\r\n]*?[ \t]-k[ \t]+)[^\s]+`), `$1[REDACTED]`},
	// A PIN assigned as digits: pin = 4321, PIN=123456, user_pin: 0000. The
	// key must end in "pin" and the value must be 4 to 12 digits, so apt
	// pins (Pin: release, Pin-Priority: 990), pin-sha256 hashes and the
	// word "pinned" are not touched.
	{regexp.MustCompile(`(?i)(\b(?:[a-z0-9]+[_.-])*pin["']?[ \t]*[:=][ \t]*["']?)[0-9]{4,12}\b`), `$1[REDACTED]`},
}

// secretKey names a key that carries a secret. The secret word must END the
// key: DB_PASSWORD, rootpassword, requirepass, api-key, secret_key_base and
// auth_token are keys whose value is a credential, while password_encryption,
// server_tokens, secrets_file or passwords (plural) name a setting or a noun
// whose value (md5, off, a path, "are stored") is the finding itself and must
// stay readable. The short word "auth" must be its own token separated by
// _ . or - (basic_auth, basic-auth), so sshd and PAM settings such as
// authenticationmethods, authorizedkeysfile or preauth keep their values.
// The same holds for "pw": pw, db_pw, rootpw, bindpw and olcRootPW are keys,
// a word that merely ends in those two letters is not.
const secretKey = `[A-Z0-9_.-]*(?:pass(?:word|wd|code|[ _-]?phrase)?|pwd|secret(?:[_-]?key(?:[_-]?base)?)?|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|salt|app[_-]?key|account[_-]?key|authtok|masterauth|(?:encryption|signing|session|hmac|master|pre[_-]?shared)[_-]?key)|(?:[A-Z0-9]+[_.-])*(?:auth|psk|(?:olc)?(?:root|bind|admin|db|user)?pw)` // #nosec G101 -- key-name pattern used to find and redact secrets, not a credential

// keyHead matches a key that names a secret and the separator after it:
// key = , key: , key => , "key": , ['key'] = and "key value". The value is not part of
// the pattern; valueSpan reads it, because its grammar depends on quoting
// and on the separator, and a regular expression that stops at the first
// space, comma or semicolon leaks the rest of the secret.
var keyHead = regexp.MustCompile(`(?i)\b(` + secretKey + `)(["']?\]?)(\s*(?:=>|:=|[:=])\s*|[ \t]+)`)

// harmless values are kept after a secret-looking key: they are setting
// values such as "PasswordAuthentication no", never credible secrets.
var harmless = map[string]bool{
	"yes": true, "no": true, "true": true, "false": true, "on": true, "off": true, "none": true, "null": true,
	"0": true, "1": true, "enabled": true, "disabled": true, "empty": true,
	// hash method names and report nouns that follow "password" in prose
	"md5": true, "scram-sha-256": true, "sha256": true, "sha512": true, "crypt": true, "plaintext": true, "hashed": true, "hashes": true,
	"directive": true, "file": true, "files": true, "method": true, "line": true, "stored": true, "setting": true, "field": true, "policy": true, "prompt": true,
}

// proseNouns follow a key name in a sentence a check wrote ("the WEBUI_AUTH
// variable is false"). They are kept only in the "key value" form; after = or
// : they are a value like any other.
var proseNouns = map[string]bool{
	"variable": true, "option": true, "parameter": true, "value": true, "argument": true, "flag": true,
	"header": true, "attribute": true, "entry": true, "environment": true,
}

// connectors are prose words that may sit between a secret-looking key and
// its value ("password is S3cr3t!"). They are skipped, never trusted.
var connectors = map[string]bool{
	"is": true, "was": true, "are": true, "be": true, "been": true, "will": true, "must": true, "should": true,
	"can": true, "cannot": true, "may": true, "the": true, "a": true, "an": true, "to": true, "of": true,
	"and": true, "or": true, "not": true, "for": true, "has": true, "have": true, "now": true, "still": true,
}

// descriptors end a prose sentence without a secret ("password is required").
var descriptors = map[string]bool{
	"required": true, "optional": true, "missing": true, "unset": true, "expired": true, "incorrect": true,
	"invalid": true, "wrong": true, "needed": true, "changed": true, "locked": true, "set": true,
}

// proseTail decides what follows a connector word after a secret-looking
// key. It returns -1 when the rest of the line holds no secret (only
// connectors, descriptors or harmless values follow), otherwise the offset in
// s where redaction must start; redaction then runs to the end of the line.
func proseTail(s string, from int) int {
	i := from
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || s[i] == '\n' || s[i] == '\r' {
			return -1
		}
		j := i
		for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != '\r' {
			j++
		}
		w := strings.ToLower(trimWord(s[i:j]))
		switch {
		case connectors[w]:
			i = j
		case descriptors[w] || harmless[w] || w == "":
			return -1
		default:
			return i
		}
	}
}

func lineEnd(s string, from int) int {
	if k := strings.IndexAny(s[from:], "\r\n"); k >= 0 {
		return from + k
	}
	return len(s)
}

// bareNouns are secret key words standing alone as an English noun
// ("password", "credential"). In the whitespace form ("password change",
// "credential assignment", "password or keyboard-interactive") they are
// usually prose, so the value must look like a credential (a digit, a symbol
// or quotes) before it is masked. Prefixed keys (DB_PASSWORD, requirepass)
// and the key = value and key: value forms are always masked.
var bareNouns = map[string]bool{
	"password": true, "passwd": true, "passphrase": true, "pwd": true, "secret": true, "token": true,
	"credential": true, "salt": true, "auth": true, "pass": true, "pass phrase": true, "psk": true,
	"pw": true, "passcode": true,
}

// notKeys are words that end in a secret key word but never carry one: the
// sudoers NOPASSWD tag is followed by the commands it applies to, and
// password-auth, system-auth and the like are PAM stack file names.
// Web server directives ending in "pass" name where requests are sent, which
// is the finding itself, never a credential.
var notKeys = map[string]bool{
	"nopasswd": true, "sshpass": true, "htpasswd": true,
	// PAM stack file names (include and substack targets).
	"password-auth": true, "system-auth": true, "common-auth": true, "smartcard-auth": true, "fingerprint-auth": true,
	"proxy_pass": true, "fastcgi_pass": true, "uwsgi_pass": true, "scgi_pass": true, "grpc_pass": true,
	"memcached_pass": true, "proxypass": true, "proxypassmatch": true, "proxypassreverse": true,
}

// lookupValues are the words that follow "passwd:" in nsswitch.conf (name
// service sources) and "auth:" in a mail server banner or config (SASL
// mechanisms). A line made only of them is a setting, not a credential.
var lookupValues = map[string]map[string]bool{
	"passwd": {"files": true, "compat": true, "systemd": true, "sss": true, "ldap": true, "nis": true, "nisplus": true,
		"db": true, "winbind": true, "hesiod": true, "cache": true, "extrausers": true, "altfiles": true, "mymachines": true},
	"auth": {"plain": true, "login": true, "cram-md5": true, "digest-md5": true, "scram-sha-1": true, "scram-sha-256": true,
		"gssapi": true, "ntlm": true, "external": true, "anonymous": true, "xoauth2": true, "oauthbearer": true},
}

// lineStart reports whether only spaces and tabs sit between the start of
// the line and s[i].
func lineStart(s string, i int) bool {
	for i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
		i--
	}
	return i == 0 || s[i-1] == '\n' || s[i-1] == '\r'
}

// lookupLine reports whether key and value read "passwd: files systemd" or
// "auth: PLAIN LOGIN": every word is a known source or mechanism, or a
// bracketed nsswitch action such as [NOTFOUND=return].
func lookupLine(key, value string) bool {
	known := lookupValues[key]
	words := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
	if known == nil || len(words) == 0 {
		return false
	}
	for _, w := range words {
		if !known[strings.ToLower(w)] && !(strings.HasPrefix(w, "[") && strings.HasSuffix(w, "]")) {
			return false
		}
	}
	return true
}

// trimWord drops the punctuation that closes a word in a sentence.
func trimWord(w string) string { return strings.TrimRight(w, ").,;:!?") }

// credentialShaped reports whether a bare value could be a credential: it
// holds a digit or a symbol other than the hyphen used in ordinary words.
func credentialShaped(v string) bool {
	for _, r := range v {
		if r >= '0' && r <= '9' {
			return true
		}
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' || r == '.' || r == ',' || r == ';') {
			return true
		}
	}
	return false
}

func anyCredentialShaped(s string) bool {
	for _, w := range strings.Fields(s) {
		if credentialShaped(trimWord(w)) {
			return true
		}
	}
	return false
}

func firstWord(s string) string {
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}

// quotedEnd returns the index just after the quoted value that starts at
// s[i], and whether its closing quote was found. A backslash escapes the next
// byte and a doubled quote ('it”s', as in SQL, ini files and shells) is a
// quote inside the value. Without a closing quote the value runs to the end
// of the line, so an unterminated secret is still covered whole.
func quotedEnd(s string, i int) (end int, closed bool) {
	q := s[i]
	j := i + 1
	for j < len(s) {
		switch c := s[j]; {
		case c == '\n' || c == '\r':
			return j, false
		case c == '\\' && j+1 < len(s) && s[j+1] != '\n' && s[j+1] != '\r':
			j += 2
		case c == q && j+1 < len(s) && s[j+1] == q:
			j += 2
		case c == q:
			return j + 1, true
		default:
			j++
		}
	}
	return j, false
}

// assignedEnd returns where an unquoted value after = or : ends. Passwords
// hold spaces, commas, semicolons and @ signs, so the value runs to the end
// of the line. Only where the key itself sits in a URL query (after ? or &)
// or in a connection string (after ;) does the next & or ; end it, because
// there the separator is part of the surrounding grammar.
func assignedEnd(s string, keyStart, from, end int) int {
	k := keyStart
	if k > 0 && (s[k-1] == '"' || s[k-1] == '\'') {
		k--
	}
	stop := ""
	if k > 0 {
		switch s[k-1] {
		case '?', '&':
			stop = "& \t#\"'<>"
		case ';':
			stop = ";\"'"
		}
	}
	if stop != "" {
		if i := strings.IndexAny(s[from:end], stop); i >= 0 {
			end = from + i
		}
	}
	for end > from && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return end
}

// settingTail reports whether what follows a setting value on its line is
// only closing punctuation, a comment or a bracketed note, and so cannot be
// the rest of a secret that merely begins with "no" or "0".
func settingTail(rest string) bool {
	t := strings.TrimLeft(rest, ",;)}")
	if t == "" {
		return true
	}
	if t[0] != ' ' && t[0] != '\t' {
		return false
	}
	t = strings.TrimLeft(t, " \t")
	return t == "" || t[0] == '#' || t[0] == '(' || strings.HasPrefix(t, "//")
}

func redactKeyValue(s string) string {
	var b strings.Builder
	last := 0
	// eol caches the end of the current line, so a line with many keys is
	// not scanned to its end once per key.
	eolFrom, eolAt := 0, -1
	eol := func(from int) int {
		if eolAt < 0 || from < eolFrom || from > eolAt {
			eolFrom, eolAt = from, lineEnd(s, from)
		}
		return eolAt
	}
	for _, m := range keyHead.FindAllStringSubmatchIndex(s, -1) {
		if m[0] < last {
			continue // inside a span already redacted
		}
		if m[2] > 0 && (s[m[2]-1] == '/' || s[m[2]-1] == '.') {
			continue // a file path such as /etc/passwd, not a key
		}
		key := strings.ToLower(s[m[2]:m[3]])
		if notKeys[key] || strings.HasSuffix(key, "bypass") {
			continue
		}
		sep := s[m[6]:m[7]]
		assign := strings.ContainsAny(sep, ":=")
		start := m[7]
		if start >= len(s) || s[start] == '\n' || s[start] == '\r' {
			continue
		}
		if !assign && m[2] > 0 && s[m[2]-1] == '-' && s[start] == '-' {
			// "--init-token --so-pin 1234": what follows an option name is
			// the next option, not its value.
			continue
		}
		prose := bareNouns[key] && !assign
		if !assign && strings.ContainsRune("[(#", rune(s[start])) {
			// "password [success=1 default=ignore] pam_unix.so" (PAM), "asks
			// for no password (Defaults:bob)" and a trailing comment: what
			// follows the word is a bracketed note, not a value.
			continue
		}
		if strings.Contains(sep, ":") && lineStart(s, m[2]) && lookupLine(key, s[start:eol(start)]) {
			continue
		}
		var end int
		if strings.HasPrefix(s[start:], "[REDACTED") {
			// An earlier pattern masked the start of the value. After = or :
			// whatever is glued on behind the marker is the rest of it.
			mark := strings.IndexByte(s[start:], ']')
			if !assign || mark < 0 {
				continue
			}
			end = assignedEnd(s, m[2], start, eol(start))
			if start+mark+1 >= end || settingTail(s[start+mark+1:end]) {
				continue
			}
		} else if s[start] == '"' || s[start] == '\'' {
			var closed bool
			end, closed = quotedEnd(s, start)
			// 'a'b: text glued to the closing quote is still the value.
			if closed && assign && end < len(s) && !strings.ContainsRune(" \t\r\n,;)}]&", rune(s[end])) {
				end = assignedEnd(s, m[2], end, eol(end))
			} else if closed && end-start == 2 {
				continue // an empty value
			}
		} else {
			// OpenSSL cipher lists name PSK as a token (kPSK:aNULL, "PSK SRP");
			// a pre-shared key is assigned with = or quoted.
			if strings.HasSuffix(key, "psk") && !strings.Contains(sep, "=") {
				continue
			}
			lineStop := eol(start)
			tok := start
			for tok < lineStop && !strings.ContainsRune(" \t,;}", rune(s[tok])) {
				tok++
			}
			if tok == start && !assign {
				continue
			}
			if assign {
				end = assignedEnd(s, m[2], start, lineStop)
			} else {
				end = tok
			}
			if end <= start {
				continue
			}
			val := s[start:tok]
			w := strings.ToLower(val)
			switch {
			case !assign && proseNouns[w]:
				continue
			case harmless[w] || descriptors[w]:
				// A setting value such as "PasswordAuthentication no". After =
				// or : it is kept only when nothing but punctuation or a
				// comment follows, so "password = no way jose" is still masked.
				rest := s[tok:end]
				if !assign || settingTail(rest) {
					continue
				}
			case connectors[w] && (!assign || bareNouns[key]):
				// Prose such as "password is required" or "DB password: is
				// X". DB_PASSWORD=is... is an assignment, never prose.
				if prose && (w == "and" || w == "or") {
					continue // "the root password and Ctrl+Alt+Del": a list, not a value
				}
				at := proseTail(s, tok)
				if at < 0 {
					// "password: is required" is prose. After = or : it is
					// kept only when the whole value reads as plain words.
					if !assign || !anyCredentialShaped(s[start:end]) {
						continue
					}
					break
				}
				start, end = at, eol(at)
				if prose && !credentialShaped(trimWord(firstWord(s[at:end]))) {
					continue
				}
				// "secret_key_base is read from the environment": after a
				// connector, three or more plain words are a sentence about
				// the key. One or two words, or anything shaped like a
				// credential, are still masked.
				if !assign && len(strings.Fields(s[at:end])) >= 3 && !anyCredentialShaped(s[at:end]) {
					continue
				}
				// "(the password is hunter2) and so on": the sentence in
				// brackets ends at its closing bracket.
				if c := strings.IndexAny(s[start:end], "()"); c > 0 && s[start+c] == ')' {
					end = start + c
				}
			case prose && !credentialShaped(trimWord(val)):
				// A router or daemon config line that is nothing but the
				// directive and one word ("password bgpsecretword") carries
				// the secret; the same two words inside a sentence do not.
				if !(key == s[m[2]:m[3]] && len(val) >= 8 && tok == lineStop && lineStart(s, m[2]) && !proseNouns[w]) {
					continue
				}
			}
		}
		b.WriteString(s[last:start])
		b.WriteString("[REDACTED]")
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

// community matches an SNMP community directive and its value: rocommunity
// and rwcommunity (snmpd.conf), "snmp-server community" and a line that
// starts with "community".
var community = regexp.MustCompile(`(?im)\b(r[ow]community6?|snmp(?:-server)?[ \t]+community)([ \t]+)(\S+)|^([ \t]*community)([ \t]+)(\S+)`)

// com2sec matches the snmpd.conf directive that maps a community to a
// security name: com2sec [-Cn CONTEXT] SECNAME SOURCE COMMUNITY (also
// com2sec6 and com2secunix). The community is the last field.
var com2sec = regexp.MustCompile(`(?i)(\bcom2sec(?:6|unix)?(?:[ \t]+-Cn[ \t]+\S+)?[ \t]+)(\S+)([ \t]+\S+[ \t]+)(\S+)`)

// trapSink matches the snmpd.conf trap destinations, whose second field is
// the community sent with each trap: trapsink HOST COMMUNITY [PORT], and
// the same for trap2sink and informsink.
var trapSink = regexp.MustCompile(`(?i)(\b(?:trap2?sink|informsink)[ \t]+)(\S+)([ \t]+)(\S+)`)

// createUser matches an snmpd.conf or snmpusm createUser line to its end:
// createUser [-e ENGINEID] NAME (MD5|SHA...) AUTHPASS [(DES|AES...) [PRIVPASS]].
// Both passphrases (or the keys given with -m, -l or -k) are secrets.
var (
	createUser = regexp.MustCompile(`(?i)\bcreateUser[ \t]+[^\r\n]*`)
	snmpWord   = regexp.MustCompile(`"[^"]*"?|'[^']*'?|\S+`)
	snmpAuth   = regexp.MustCompile(`(?i)^(?:MD5|SHA(?:-?[0-9]+)?)$`)
	snmpPriv   = regexp.MustCompile(`(?i)^(?:DES|3DES|AES(?:-?[0-9]+C?)?)$`)
)

// redactCreateUser masks the passphrases of one createUser line. The
// authentication type must directly follow the user name, so a sentence
// about the directive is returned as it is.
func redactCreateUser(line string) string {
	var b strings.Builder
	words := snmpWord.FindAllStringIndex(line, -1)
	typeAt := 2 // createUser NAME TYPE
	if len(words) > 1 && line[words[1][0]:words[1][1]] == "-e" {
		typeAt = 4 // createUser -e ENGINEID NAME TYPE
	}
	// state 0: before the authentication type; 1: its secret is next;
	// 2: a privacy type may follow; 3: its secret is next; 4: done.
	last, state := 0, 0
	for i, w := range words {
		word := line[w[0]:w[1]]
		switch state {
		case 0:
			if i == typeAt && snmpAuth.MatchString(word) {
				state = 1
			}
		case 1, 3:
			if word == "-m" || word == "-l" || word == "-k" {
				continue
			}
			if connectors[strings.ToLower(word)] {
				return line // a sentence, not a directive
			}
			b.WriteString(line[last:w[0]])
			b.WriteString("[REDACTED]")
			last = w[1]
			state++
		case 2:
			state = 4
			if snmpPriv.MatchString(word) {
				state = 3
			}
		}
	}
	b.WriteString(line[last:])
	return b.String()
}

// communityProse are words a check writes after the directive name.
var communityProse = map[string]bool{"uses": true, "with": true, "name": true, "names": true, "string": true, "strings": true, "line": true, "lines": true}

// redactCommunities masks SNMP community strings, which are passwords. The
// default names public and private are the finding itself and stay, and so do
// the words of a sentence a check wrote about the directive. A line that
// only starts with the word community is masked when its value is shaped
// like a credential ("community public123", not "community edition").
func redactCommunities(s string) string {
	s = com2sec.ReplaceAllStringFunc(s, func(h string) string {
		m := com2sec.FindStringSubmatch(h)
		// "com2sec is not configured" is a sentence, not a directive.
		if v := strings.ToLower(m[4]); v == "public" || v == "private" || connectors[strings.ToLower(m[2])] || strings.HasPrefix(m[4], "[REDACTED") {
			return h
		}
		return m[1] + m[2] + m[3] + "[REDACTED]"
	})
	s = trapSink.ReplaceAllStringFunc(s, func(h string) string {
		m := trapSink.FindStringSubmatch(h)
		v := strings.ToLower(trimWord(m[4]))
		if v == "public" || v == "private" || connectors[strings.ToLower(m[2])] || connectors[v] || communityProse[v] || strings.HasPrefix(m[4], "[REDACTED") {
			return h
		}
		return m[1] + m[2] + m[3] + "[REDACTED]"
	})
	return community.ReplaceAllStringFunc(s, func(h string) string {
		m := community.FindStringSubmatch(h)
		head, val, bare := m[1]+m[2], m[3], false
		if m[4] != "" {
			head, val, bare = m[4]+m[5], m[6], true
		}
		v := strings.ToLower(trimWord(val))
		if v == "public" || v == "private" || connectors[v] || harmless[v] || descriptors[v] || proseNouns[v] || communityProse[v] ||
			strings.HasPrefix(val, "[REDACTED") || bare && !credentialShaped(v) {
			return h
		}
		return head + "[REDACTED]"
	})
}

// pinFlag matches a PIN or PUK given to a command as an option value:
// --pin 1234, --so-pin=87654321, --new-pin abc123 (pkcs11-tool, softhsm2-util
// and similar). barePin matches the same names written without dashes and
// followed by digits: so-pin 12345678, user-pin 1234.
var (
	pinFlag = regexp.MustCompile(`(?im)((?:^|[\s"'])--?(?:[a-z]+-)*(?:pin|puk)(?:[ \t]+|=))("[^"\n]*"|'[^'\n]*'|["']?[^\s"']+)`)
	barePin = regexp.MustCompile(`(?i)(\b(?:so|user|new|old)[_-]pin[ \t]+["']?)[0-9]{4,12}\b`)
)

// redactPins masks PIN values that follow an option or key name without an
// assignment sign (the assigned form is a pattern rule). A quoted value is
// masked whole, spaces included. A following option and the words of a
// sentence ("--pin is required") stay.
func redactPins(s string) string {
	s = pinFlag.ReplaceAllStringFunc(s, func(h string) string {
		m := pinFlag.FindStringSubmatch(h)
		open, val, shut := splitQuotes(m[2])
		v := strings.ToLower(trimWord(val))
		if strings.HasPrefix(v, "-") || connectors[v] || harmless[v] || descriptors[v] || proseNouns[v] || strings.HasPrefix(val, "[REDACTED") {
			return h
		}
		return m[1] + open + "[REDACTED]" + shut
	})
	return barePin.ReplaceAllString(s, "${1}[REDACTED]")
}

// splitQuotes splits an option value into its opening quote, content and
// closing quote; each quote is empty when the value has none.
func splitQuotes(v string) (open, val, shut string) {
	if v == "" || v[0] != '"' && v[0] != '\'' {
		return "", v, ""
	}
	open, val = v[:1], v[1:]
	if strings.HasSuffix(val, open) {
		val, shut = val[:len(val)-1], open
	}
	return open, val, shut
}

// snmpTool matches the name of a net-snmp client command, or the trapsess
// directive of snmpd.conf, which takes the same options. The snmpd and
// snmptrapd daemons are left out: their -c names a configuration file.
// snmpSecret matches the options of those commands whose value is a
// credential: -c COMMUNITY, -A AUTHPASSPHRASE and -X PRIVPASSPHRASE. The
// option letters are case sensitive (-a and -x name the protocols).
var (
	snmpTool   = regexp.MustCompile(`(?i)(?:^|[\s/;|&(\x60"'])(?:snmp(?:get|getnext|walk|bulkget|bulkwalk|set|table|trap|inform|df|status|delta|netstat|ping|test|usm|vacm)|trapsess)(?:[\s"']|$)`)
	snmpSecret = regexp.MustCompile(`([ \t]-[cAX][ \t]*)("[^"\n]*"|'[^'\n]*'|["']?[^\s"']+)`)
)

// redactSNMPArgs masks the community and the passphrases given as options
// to an SNMP command, on the rest of the line that names the command. The
// same letters after any other command ("gcc -c file.c", "tar -A", "grep -A
// 3") are untouched. The default communities public and private are the
// finding itself and stay.
func redactSNMPArgs(s string) string {
	if !strings.Contains(s, "snmp") && !strings.Contains(s, "trapsess") && !strings.Contains(s, "SNMP") && !strings.Contains(s, "Snmp") {
		return s
	}
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		loc := snmpTool.FindStringIndex(line)
		if loc == nil {
			continue
		}
		at := loc[1] - 1 // keep the separator after the command name
		if at < loc[0] {
			at = loc[0]
		}
		lines[i] = line[:at] + snmpSecret.ReplaceAllStringFunc(line[at:], func(h string) string {
			m := snmpSecret.FindStringSubmatch(h)
			open, val, shut := splitQuotes(m[2])
			v := strings.ToLower(trimWord(val))
			if v == "public" || v == "private" || strings.HasPrefix(v, "-") || connectors[v] || communityProse[v] || strings.HasPrefix(val, "[REDACTED") {
				return h
			}
			return m[1] + open + "[REDACTED]" + shut
		})
	}
	return strings.Join(lines, "\n")
}

// cookieHeader matches a Cookie or Set-Cookie header line.
var cookieHeader = regexp.MustCompile(`(?i)\b(set-cookie2?|cookie)(\s*:[ \t]*)([^\r\n]+)`)

// redactCookies masks cookie values and keeps what a finding needs: the
// cookie names and, for Set-Cookie, the attributes (Path, Secure, HttpOnly,
// SameSite). A session cookie value is a credential.
func redactCookies(s string) string {
	return cookieHeader.ReplaceAllStringFunc(s, func(h string) string {
		m := cookieHeader.FindStringSubmatch(h)
		parts := strings.Split(m[3], ";")
		for i, p := range parts {
			name, val, ok := strings.Cut(p, "=")
			if !ok || strings.TrimSpace(val) == "" || strings.ContainsAny(strings.TrimSpace(name), " \t") {
				continue
			}
			parts[i] = name + "=[REDACTED]"
			if strings.HasPrefix(strings.ToLower(m[1]), "set-") {
				break // the first pair is the cookie; the rest are attributes
			}
		}
		return m[1] + m[2] + strings.Join(parts, ";")
	})
}

// urlHead finds the start of a URL; redactURLUserinfo reads the rest.
var urlHead = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://`)

// redactURLUserinfo masks credentials whose password holds a raw slash,
// question mark or hash (https://user:pa/ss@host/x), which the authority
// pattern above cannot see because those characters end the authority. When the text before the first
// slash reads user:something, the something is not a port number, and an @
// follows later in the same token, everything up to the last @ is userinfo.
//
// Limit: a password that begins with digits and then a slash (user:12/x@h)
// reads exactly like host:port/path with an @ in the path, and is left
// alone so that ordinary URLs keep their paths.
func redactURLUserinfo(s string) string {
	var b strings.Builder
	last := 0
	seen := 0 // end of the last token read, so each byte is scanned once
	for _, m := range urlHead.FindAllStringIndex(s, -1) {
		if m[0] < last || m[0] < seen {
			continue
		}
		start := m[1]
		end := start
		for end < len(s) && !strings.ContainsRune(" \t\r\n\"'<>", rune(s[end])) {
			end++
		}
		seen = end
		tok := s[start:end]
		slash := strings.IndexAny(tok, "/?#")
		at := strings.LastIndexByte(tok, '@')
		if slash < 0 || at < slash {
			continue // no slash before the last @: the authority pattern covered it
		}
		if strings.HasPrefix(tok, "[REDACTED]@") {
			// The authority pattern already found credentials here, and an @
			// follows a later / ? or #: the password held one of those and
			// part of it is still showing. Mask up to the last @.
			if at == len("[REDACTED]") {
				continue
			}
		} else if _, pw, ok := strings.Cut(tok[:slash], ":"); !ok || pw == "" || strings.Trim(pw, "0123456789") == "" {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString("[REDACTED]")
		last = start + at
	}
	b.WriteString(s[last:])
	return b.String()
}

// userHash matches name:<32 hex> and name:realm:<32 hex>, the shape of an
// MD5 password hash in htdigest files and application user tables.
var userHash = regexp.MustCompile(`(^|[\s'"=(,;|])([A-Za-z0-9._@-]+)((?::[^:\s]*)?:)([0-9a-fA-F]{32})($|[^0-9A-Za-z])`)

// digestLabels name a value that is a published checksum or identifier, not
// a secret. A hex or base64 run that follows one of them is kept.
var digestLabels = []string{"sha1", "sha224", "sha256", "sha384", "sha512", "sha3", "md5", "md5sum", "sha1sum", "sha256sum", "sha512sum", "blake2", "blake2b", "blake3", "checksum", "digest", "fingerprint", "hash", "commit", "revision", "rev", "etag", "uuid", "id", "image", "layer", "integrity", "serial", "build"}

func isDigestLabel(w string) bool {
	w = strings.ToLower(w)
	// SHA-256, sha_512 and SHA3-256 are spellings of the same labels.
	if t := strings.NewReplacer("-", "", "_", "").Replace(w); strings.HasPrefix(t, "sha") && len(t) > 3 && len(t) <= 9 && strings.Trim(t[3:], "0123456789") == "" {
		return true
	}
	for _, l := range digestLabels {
		if w == l || strings.HasSuffix(w, "_"+l) || strings.HasSuffix(w, "-"+l) || strings.HasSuffix(w, "."+l) {
			return true
		}
	}
	return false
}

func redactUserHashes(s string) string {
	return userHash.ReplaceAllStringFunc(s, func(h string) string {
		m := userHash.FindStringSubmatch(h)
		if isDigestLabel(m[2]) {
			return h // md5:<hex> or checksum:<hex> labels a digest, not a user
		}
		return m[1] + m[2] + m[3] + "[REDACTED HASH]" + m[5]
	})
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// labelled reports whether the run starting at s[i] follows a digest label
// on the same line ("sha256: <hex>", "commit <hex>", "'sha384-<base64>'").
func labelled(s string, i int) bool {
	j := i
	for j > 0 && i-j < 8 && strings.ContainsRune(" \t:=-('\"", rune(s[j-1])) {
		j--
	}
	k := j
	for k > 0 && j-k < 24 && (isAlnum(s[k-1]) || s[k-1] == '_' || s[k-1] == '-' || s[k-1] == '.') {
		k--
	}
	return k < j && isDigestLabel(s[k:j])
}

// compared reports whether the hex run starting at s[i] follows a word a
// check uses when it compares two digests ("expected <hex>, got <hex>").
func compared(s string, i int) bool {
	j := i
	for j > 0 && (s[j-1] == ' ' || s[j-1] == ':') {
		j--
	}
	k := j
	for k > 0 && j-k < 10 && s[k-1] >= 'a' && s[k-1] <= 'z' {
		k--
	}
	switch s[k:j] {
	case "expected", "got", "want", "wanted", "actual", "recorded":
		return j < i
	}
	return false
}

// isUUID reports whether s[i:] starts with a UUID (8-4-4-4-12 hex digits).
func isUUID(s string, i int) bool {
	if i+36 > len(s) {
		return false
	}
	for k := 0; k < 36; k++ {
		c := s[i+k]
		if k == 8 || k == 13 || k == 18 || k == 23 {
			if c != '-' {
				return false
			}
		} else if !isHex(c) {
			return false
		}
	}
	return true
}

// withoutUUIDs returns the length of s[from:to] not counting any UUID in it.
func withoutUUIDs(s string, from, to int) int {
	n := to - from
	for i := from; i+36 <= to; i++ {
		if isUUID(s, i) && (i == from || !isAlnum(s[i-1])) {
			n -= 36
			i += 35
		}
	}
	return n
}

// pathLike reports whether the run s[from:to] is a file path rather than
// base64 that happens to hold a slash: it starts with a slash (or follows a
// dot or tilde) or has a segment between two slashes, and at least one of its
// segments is an ordinary word of three or more letters (sys, firmware,
// wp-content, Users). Random base64 almost never has such a segment.
func pathLike(s string, from, to int) bool {
	run := s[from:to]
	slashes := strings.Count(run, "/")
	rooted := run[0] == '/' || from > 0 && (s[from-1] == '.' || s[from-1] == '~')
	if slashes == 0 || !rooted && slashes < 2 {
		return false
	}
	for len(run) > 0 {
		seg := run
		if i := strings.IndexByte(run, '/'); i >= 0 {
			seg, run = run[:i], run[i+1:]
		} else {
			run = ""
		}
		letters, changes, word := 0, 0, true
		var prev byte
		for i := 0; i < len(seg) && word; i++ {
			c := seg[i]
			switch {
			case c == '-' || c == '_':
				continue
			case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
				up := c & 0x20
				if letters > 0 && up != prev {
					changes++
				}
				prev = up
				letters++
			default:
				word = false
			}
		}
		if word && letters >= 3 && changes <= 1 {
			return true
		}
	}
	return false
}

// minRun is the shortest run the high-entropy fallback looks at.
const minRun = 32

// redactHighEntropy is the last, conservative net for key material that no
// named pattern and no key name caught: a long random-looking run standing
// on its own. It is built to leave ordinary evidence alone.
//
// Hex runs of 32 or more digits are masked unless they are plainly a digest
// or identifier: they follow a digest label (sha256:, checksum, commit, id,
// md5sum and so on), sit inside a file name or path (after / . - _ @ or
// before a file extension), follow "expected" or "got" where a check compares
// two digests, or are followed by a file name the way sha256sum prints them. So file checksums, commit ids, image digests, machine ids and
// hashed asset names stay readable; a bare 64 digit hex key does not.
//
// Base64 or base64url runs of 32 or more characters are masked only when
// they look random: upper case, lower case and digits all present, and the
// character class changes at least four times in ten (random base64 changes
// six times in ten; paths, identifiers and words change two or three times).
// Runs that begin like a path need a higher rate, and a run that is a file
// path (see pathLike) or a name around a UUID is never masked. SSH public keys
// (AAAA...), digest-labelled values (SHA256:<fingerprint>, CSP 'sha256-...')
// and everything with dots, colons or spaces in it (versions, CVE ids,
// UUIDs, unit names, cipher lists) never qualify.
func redactHighEntropy(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		c := s[i]
		if !(isAlnum(c) || c == '+' || c == '/' || c == '_' || c == '-') {
			i++
			continue
		}
		j := i
		for j < len(s) && (isAlnum(s[j]) || s[j] == '+' || s[j] == '/' || s[j] == '_' || s[j] == '-') {
			j++
		}
		start, end := i, j
		i = j
		if end-start < minRun {
			continue
		}
		// A hex run may sit inside a longer token (name-<hex>, <hex>/file);
		// find it and judge it by its own neighbours.
		if hs, he := longestHex(s, start, end); he-hs >= minRun {
			if keepHex(s, hs, he) {
				continue
			}
			b.WriteString(s[last:hs])
			b.WriteString("[REDACTED]")
			last = he
			continue
		}
		for end < len(s) && s[end] == '=' && end-j < 2 {
			end++
		}
		if !randomLooking(s, start, j) || labelled(s, start) || strings.HasPrefix(s[start:j], "AAAA") {
			continue
		}
		if pathLike(s, start, j) || withoutUUIDs(s, start, j) < minRun {
			continue
		}
		// 'sha256-<base64>' (Content-Security-Policy, Subresource Integrity):
		// the label is part of the run.
		if d := strings.IndexAny(s[start:min(j, start+12)], "-_"); d > 0 && isDigestLabel(s[start:start+d]) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString("[REDACTED]")
		last = end
		i = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// longestHex returns the longest run of hex digits inside s[from:to] that is
// not glued to other letters or digits.
func longestHex(s string, from, to int) (int, int) {
	bs, be := from, from
	for i := from; i < to; {
		if !isHex(s[i]) {
			i++
			continue
		}
		j := i
		for j < to && isHex(s[j]) {
			j++
		}
		if j-i > be-bs && (i == 0 || !isAlnum(s[i-1])) && (j == len(s) || !isAlnum(s[j])) {
			bs, be = i, j
		}
		i = j
	}
	return bs, be
}

// keepHex reports whether a long hex run is a digest, an identifier or not
// random at all (a long decimal number, a run of one letter).
func keepHex(s string, from, to int) bool {
	var seen [256]bool
	distinct, letters, digits := 0, false, false
	for i := from; i < to; i++ {
		c := s[i] | 0x20
		if !seen[c] {
			seen[c] = true
			distinct++
		}
		if c >= 'a' {
			letters = true
		} else {
			digits = true
		}
	}
	if distinct < 8 || !letters || !digits {
		return true
	}
	if from > 0 && strings.ContainsRune("/._-@", rune(s[from-1])) {
		return true // part of a path or a file name
	}
	if to < len(s) && (s[to] == '/' || s[to] == '-' || s[to] == '_') {
		return true
	}
	if to+1 < len(s) && s[to] == '.' && isAlnum(s[to+1]) {
		return true // <hex>.js, <hex>.tar.gz
	}
	if labelled(s, from) || compared(s, from) {
		return true
	}
	// sha256sum style: "<hex>  file" or "<hex> *file".
	rest := s[to:]
	if strings.HasPrefix(rest, "  ") || strings.HasPrefix(rest, " *") {
		if t := strings.TrimLeft(rest, " *"); t != "" && t[0] != '\n' && t[0] != '\r' {
			return true
		}
	}
	return false
}

// randomLooking applies the base64 test described at redactHighEntropy.
func randomLooking(s string, from, to int) bool {
	class := func(c byte) int {
		switch {
		case c >= 'a' && c <= 'z':
			return 0
		case c >= 'A' && c <= 'Z':
			return 1
		case c >= '0' && c <= '9':
			return 2
		}
		return 3
	}
	var seen [4]bool
	changes := 0
	for i := from; i < to; i++ {
		k := class(s[i])
		seen[k] = true
		if i > from && k != class(s[i-1]) {
			changes++
		}
	}
	if !seen[0] || !seen[1] || !seen[2] {
		return false
	}
	need := 4 // changes per ten characters
	if s[from] == '/' || from > 0 && (s[from-1] == '.' || s[from-1] == '~') {
		need = 5 // begins like a path
	}
	return changes*10 >= need*(to-from-1)
}

// String returns s with every known secret pattern replaced.
func String(s string) string {
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	s = redactCookies(s)
	s = redactURLUserinfo(s)
	s = redactUserHashes(s)
	// Before the key and value rules: they would cut a quoted passphrase
	// that holds a word such as "pass" in two.
	s = createUser.ReplaceAllStringFunc(s, redactCreateUser)
	// Before the key and value rules as well: a passphrase that holds a key
	// word ("-A mypassword -x AES") would have the next option masked.
	s = redactSNMPArgs(s)
	s = redactKeyValue(s)
	s = redactCommunities(s)
	s = redactPins(s)
	s = redactHighEntropy(s)
	if len(s) > 300 {
		cut := 300
		for cut > 0 && cut < len(s) && s[cut]&0xC0 == 0x80 { // do not split a UTF-8 character
			cut--
		}
		s = s[:cut] + " [truncated]"
	}
	return s
}

// All redacts every string in a slice.
func All(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = String(s)
	}
	return out
}
