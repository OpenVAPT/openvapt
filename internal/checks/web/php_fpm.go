package web

import (
	"context"
	"path/filepath"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// WEB-PHP-006: PHP-FPM pool configuration. Pool files and the FPM php.ini
// are read; no FastCGI connection is made and no PHP code is run.

// fpmPoolPatterns are where distributions and the PHP source build keep
// pool definitions.
var fpmPoolPatterns = []string{"/etc/php/*/fpm/pool.d/*.conf", "/etc/php-fpm.d/*.conf", "/usr/local/etc/php-fpm.d/*.conf", "/etc/php*/php-fpm.d/*.conf"}

// fpmPool is one [pool] section of a pool file.
type fpmPool struct {
	name, file string
	kv         map[string]string
}

// parseFPMPools reads the ini-style pool file: [name] sections, key = value
// lines, and ';' comments. The [global] section is not a pool.
func parseFPMPools(file, text string) []fpmPool {
	var out []fpmPool
	var cur *fpmPool
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == ';' || line[0] == '#' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.TrimSpace(line[1 : len(line)-1])
			if strings.EqualFold(name, "global") {
				cur = nil
				continue
			}
			out = append(out, fpmPool{name: name, file: file, kv: map[string]string{}})
			cur = &out[len(out)-1]
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || cur == nil {
			continue
		}
		if i := strings.Index(v, " ;"); i >= 0 {
			v = v[:i]
		}
		cur.kv[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out
}

// fpmListenExposed reports a TCP listen value that is not loopback: a bare
// port (every address), a wildcard, or any other address.
func fpmListenExposed(listen string) bool {
	if listen == "" || strings.HasPrefix(listen, "/") {
		return false // not set, or a Unix socket
	}
	i := strings.LastIndex(listen, ":")
	if i < 0 {
		return true // "9000": the port on every address
	}
	host := strings.Trim(listen[:i], "[]")
	return !loopbackAddr(host)
}

// fpmExtraExtensions returns the extensions in security.limit_extensions
// that are not PHP source extensions.
func fpmExtraExtensions(v string) []string {
	var out []string
	for _, e := range strings.Fields(v) {
		switch strings.ToLower(e) {
		case ".php", ".phar", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml":
		default:
			out = append(out, e)
		}
	}
	return out
}

// fpmIniFor returns the php.ini that applies to a pool file.
func fpmIniFor(poolFile string) string {
	dir := filepath.Dir(filepath.Dir(poolFile)) // .../fpm, /etc, /usr/local/etc or /etc/php83
	if strings.HasSuffix(dir, "/fpm") {
		return dir + "/php.ini"
	}
	if dir == "/usr/local/etc" {
		return "/usr/local/etc/php/php.ini"
	}
	if strings.HasPrefix(dir, "/etc/php") {
		return dir + "/php.ini" // Alpine: /etc/php83/php-fpm.d beside /etc/php83/php.ini
	}
	return "/etc/php.ini"
}

// fixPathinfo reads cgi.fix_pathinfo from a php.ini. known is false when
// the file cannot be read. An ini that does not set it uses the default, 1.
func fixPathinfo(ctx context.Context, s sys.System, ini string) (enabled, known bool) {
	r, err := s.ReadFile(ctx, ini)
	if err != nil || !r.Complete {
		return false, false
	}
	val := "1"
	for _, line := range strings.Split(string(r.Data), "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), "cgi.fix_pathinfo") {
			val = strings.Trim(strings.TrimSpace(strings.SplitN(v, ";", 2)[0]), `"'`)
		}
	}
	return on(val), true
}

func init() {
	check.Register(&check.Check{
		ID:        "WEB-PHP-006",
		Title:     "PHP-FPM Pool Reachable or Runs Files That Are Not PHP",
		Domain:    check.DomainWeb,
		Severity:  check.High,
		Category:  check.CatConfig,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks PHP-FPM pools for a TCP listener open to other machines without listen.allowed_clients, an empty security.limit_extensions, and cgi.fix_pathinfo left on behind nginx when the extension limit is weakened.",
		Rationale: "FastCGI has no authentication: whoever can connect to a PHP-FPM port can ask it to run any PHP file on the machine with any settings, which means running code as the pool user. The PHP manual says a TCP pool must list its clients in listen.allowed_clients. security.limit_extensions is the guard that stops PHP-FPM from executing an uploaded image or text file as PHP; emptying it removes that guard. With cgi.fix_pathinfo on, PHP searches up the requested path for a file that exists, so when nginx passes a path that only ends in .php, an uploaded file earlier in the path is the one that runs unless the extension limit refuses it.",
		Detection: "Reads pool files under /etc/php/*/fpm/pool.d, /etc/php-fpm.d, /usr/local/etc/php-fpm.d and /etc/php*/php-fpm.d (Alpine). For each pool: fails when listen is a TCP address that is not loopback (a bare port, a wildcard or another address) and listen.allowed_clients is not set; fails when security.limit_extensions is set to an empty value. Also reads cgi.fix_pathinfo from the matching FPM php.ini (or a php_admin_value in the pool): when it is on (the default), nginx has a fastcgi_pass, and the pool's extension limit is empty or lists extensions that are not PHP, that is reported as a failure too. With the default limit (.php .phar) an enabled cgi.fix_pathinfo is listed as a note only, because PHP-FPM then refuses to run the other file. No connection is made to the pool.",
		Fix:       "Use a Unix socket (listen = /run/php/php-fpm.sock with listen.owner and listen.mode 0660), or bind to 127.0.0.1. If the pool must serve another host, set listen.allowed_clients to that host's address and firewall the port. Set  security.limit_extensions = .php  and  cgi.fix_pathinfo = 0  in the FPM php.ini, and in nginx add  try_files $uri =404;  to the PHP location. Restart PHP-FPM.",
		Verify:    "grep -nE '^(listen|listen.allowed_clients|security.limit_extensions)' <pool file> ; ss -tlnp | grep php-fpm  shows a socket or 127.0.0.1 only.",
		Refs:      []check.Ref{{Title: "PHP manual, FPM configuration (listen, listen.allowed_clients, security.limit_extensions)", URL: "https://www.php.net/manual/en/install.fpm.configuration.php"}, {Title: "PHP manual, core php.ini directives (cgi.fix_pathinfo)", URL: "https://www.php.net/manual/en/ini.core.php"}, {Title: "OWASP PHP Configuration Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/PHP_Configuration_Cheat_Sheet.html"}},
		Standards: check.Standards{CWE: []string{"CWE-306", "CWE-434", "CWE-1188"}, OWASP: []string{"A02:2025", "A01:2025"}, WSTG: []string{"WSTG-CONF-02"}, NIST: []string{"SC-7", "CM-6", "CM-7"}, CISTopic: "PHP-FPM pool exposure and script execution limits"},
		Run: check.Careful(func(ctx context.Context, s sys.System) []check.Result {
			var files []string
			for _, pat := range fpmPoolPatterns {
				m, _ := s.Glob(pat)
				files = append(files, m...)
			}
			sort.Strings(files)
			if len(files) == 0 {
				return []check.Result{check.SkipR("php-fpm", "No PHP-FPM pool configuration found")}
			}
			ngx := readServerConf(ctx, s, nginxKind)
			fastcgi := ngx.anyValue("fastcgi_pass")
			var bad, notes []string
			complete, pools := true, 0
			for _, file := range files {
				r, err := s.ReadFile(ctx, file)
				if err != nil {
					complete = false
					continue
				}
				complete = complete && r.Complete
				for _, p := range parseFPMPools(file, string(r.Data)) {
					pools++
					where := file + " [" + p.name + "]: "
					if l := p.kv["listen"]; fpmListenExposed(l) && p.kv["listen.allowed_clients"] == "" {
						bad = append(bad, where+"listen = "+l+" accepts FastCGI connections from other machines and listen.allowed_clients is not set")
					}
					limit, limitSet := p.kv["security.limit_extensions"]
					extra := fpmExtraExtensions(limit)
					weakened := (limitSet && limit == "") || len(extra) > 0
					if limitSet && limit == "" {
						bad = append(bad, where+"security.limit_extensions is empty, so PHP-FPM runs a file with any extension")
					}
					fix, known := fixPathinfo(ctx, s, fpmIniFor(file))
					if v, ok := p.kv["php_admin_value[cgi.fix_pathinfo]"]; ok {
						fix, known = on(v), true
					}
					switch {
					case known && fix && fastcgi && weakened:
						bad = append(bad, where+"cgi.fix_pathinfo is on behind nginx and security.limit_extensions does not limit scripts to PHP files"+extraNote(extra))
					case known && fix && fastcgi:
						notes = append(notes, where+"cgi.fix_pathinfo is on behind nginx; the extension limit ("+orDefault(limit, ".php .phar by default")+") still refuses other files, but set it to 0 as a second guard")
					}
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("php-fpm", "A PHP-FPM pool is reachable from other machines or runs files that are not PHP", bad...)}
			case !complete:
				return []check.Result{check.IncompleteR("php-fpm", "A PHP-FPM pool file could not be read completely")}
			case pools == 0:
				return []check.Result{check.SkipR("php-fpm", "PHP-FPM configuration files define no pool")}
			}
			return []check.Result{check.PassR("php-fpm", "PHP-FPM pools listen locally or name their clients, and limit scripts to PHP files", notes...)}
		}),
	})
}

func extraNote(extra []string) string {
	if len(extra) == 0 {
		return ""
	}
	return " (also allowed: " + strings.Join(extra, " ") + ")"
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
