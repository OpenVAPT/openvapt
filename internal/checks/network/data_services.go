package network

import (
	"context"
	"fmt"
	"maps"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

type configRule struct {
	id, title, summary, rationale, detection, fix, verify, cvss string
	severity                                                    check.Severity
	patterns                                                    []string
	ref                                                         check.Ref
	evaluate                                                    func([]collect.ConfigFile) (bool, []string)
	// evaluateSys, when set, replaces evaluate for rules that must also read
	// the system (for example the installed package version).
	evaluateSys func(context.Context, sys.System, []collect.ConfigFile) (bool, []string)
	// partial, when set, reports that part of the configuration (an
	// included file) was not read, so a Pass cannot be given.
	partial func(context.Context, sys.System) bool
}

func values(fs []collect.ConfigFile, keys ...string) []string {
	var out []string
	for _, f := range fs {
		for _, k := range keys {
			out = append(out, f.Values[strings.ToLower(k)]...)
		}
	}
	return out
}
func hasValue(fs []collect.ConfigFile, want func(string) bool, keys ...string) bool {
	for _, v := range values(fs, keys...) {
		if want(strings.ToLower(strings.TrimSpace(v))) {
			return true
		}
	}
	return false
}
func anyIncomplete(fs []collect.ConfigFile) bool {
	for _, f := range fs {
		if !f.Complete {
			return true
		}
	}
	return false
}
func evidence(fs []collect.ConfigFile, keys ...string) []string {
	var out []string
	for _, f := range fs {
		for _, k := range keys {
			for _, v := range f.Values[strings.ToLower(k)] {
				out = append(out, fmt.Sprintf("%s: %s = %s", f.Path, k, v))
			}
		}
	}
	return out
}

func registerConfig(r configRule) {
	check.Register(&check.Check{ID: r.id, Title: r.title, Domain: check.DomainNetwork, Severity: r.severity, Category: check.CatData, Effort: check.EffortLow, CVSS: r.cvss,
		Summary: r.summary, Rationale: r.rationale, Detection: r.detection, Fix: r.fix, Verify: r.verify, Refs: []check.Ref{r.ref},
		Standards: dataStandards(r.id),
		Run: func(ctx context.Context, s sys.System) []check.Result {
			fs, refused := collect.ReadConfigsGap(ctx, s, r.patterns...)
			if len(fs) == 0 {
				if len(refused) > 0 {
					return []check.Result{check.IncompleteR(strings.Join(refused, ", "), collect.LinkGapMessage, refused...)}
				}
				return []check.Result{check.SkipR(strings.Join(r.patterns, ", "), "Service configuration was not found")}
			}
			var bad bool
			var ev []string
			if r.evaluateSys != nil {
				bad, ev = r.evaluateSys(ctx, s, fs)
			} else {
				bad, ev = r.evaluate(fs)
			}
			if bad {
				return []check.Result{check.FailR(fs[0].Path, r.summary, ev...)}
			}
			if len(refused) > 0 {
				return []check.Result{check.IncompleteR(fs[0].Path, collect.LinkGapMessage, refused...)}
			}
			if anyIncomplete(fs) || (r.partial != nil && r.partial(ctx, s)) {
				return []check.Result{check.IncompleteR(fs[0].Path, "Configuration input was truncated or an included file was not read; the result cannot be established")}
			}
			return []check.Result{check.PassR(fs[0].Path, "Required security settings are present", ev...)}
		},
	})
}

func init() {
	registerConfig(configRule{
		id:        "NET-DB-002",
		title:     "Redis Authentication and Network Binding",
		summary:   "Redis accepts network connections without authentication.",
		rationale: "An unauthenticated network-reachable Redis instance can disclose or alter data and may permit dangerous administrative operations.",
		detection: "Parses redis.conf for bind, protected-mode, requirepass and ACL user lines. Each bind address is judged on its own. It fails when Redis binds beyond loopback and an enabled user has nopass, or when there is no password at all and protected-mode is set to no. An unset bind with protected mode on (the default) passes with a note, because Redis then refuses passwordless connections from other machines. It does not connect or authenticate, and it never copies a password.",
		fix:       "Set protected-mode yes, configure ACL users with strong secrets, bind to 127.0.0.1 and ::1, and restrict remote access with a firewall.",
		verify:    "Inspect the effective configuration and the listening socket after a reload.",
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		severity:  check.Critical,
		patterns:  []string{"/etc/redis/redis.conf", "/etc/redis.conf"},
		ref:       check.Ref{Title: "Redis Security", URL: "https://redis.io/docs/latest/operate/oss_and_stack/management/security/"},
		evaluate:  redisEvaluate,
	})
	registerConfig(configRule{
		id:        "NET-DB-003",
		title:     "MongoDB Authorization and Network Binding",
		summary:   "MongoDB binds beyond loopback while authorization is not enabled.",
		rationale: "MongoDB without authorization on a network-reachable address permits unauthenticated database access.",
		detection: "Parses the mongod configuration for security.authorization, net.bindIp (a comma separated list, each address judged on its own) and net.bindIpAll. It fails when an address is not loopback, or bindIpAll is true, while authorization is not enabled. An unset bindIp is the default of localhost. Authorization off on loopback only passes with a note.",
		fix:       "Set security.authorization to enabled and net.bindIp to 127.0.0.1, then allow only approved clients through a controlled network path.",
		verify:    "Confirm port 27017 is loopback-only with ss -tlnp, and that a client without credentials is refused.",
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		severity:  check.Critical,
		patterns:  []string{"/etc/mongod.conf", "/etc/mongodb.conf"},
		ref:       check.Ref{Title: "MongoDB Security Checklist", URL: "https://www.mongodb.com/docs/manual/administration/security-checklist/"},
		evaluate:  mongoEvaluate,
	})
	registerConfig(configRule{
		id:        "NET-DB-004",
		title:     "PostgreSQL Passwordless Access for Network Clients",
		summary:   "PostgreSQL accepts trust or ident authentication from the network, so a client can connect with no password.",
		rationale: "Trust authentication for network clients allows database access without a password. Ident authentication over TCP believes whatever user name the client machine reports, so any machine the rule covers can claim any database user.",
		detection: "Reads pg_hba.conf of every cluster rule by rule, with the files its include, include_if_exists and include_dir lines name under the PostgreSQL folders. It fails on a host rule with the trust or ident method whose address is not loopback (the keywords all and samenet count as network addresses). A rule that lets every address attempt a password or certificate login (for example 0.0.0.0/0 with scram-sha-256) is not reported here; whether the port is reachable is covered by the listener and firewall checks. Trust for local sockets or loopback is rated by NET-DB-024, and md5 by NET-DB-019.",
		fix:       "Bind PostgreSQL to required interfaces only and replace trust and ident rules for network clients with narrow CIDRs and scram-sha-256. Caution: users whose passwords are stored as md5 cannot log in with scram-sha-256 until their password is set again with password_encryption = scram-sha-256, so reset them first and reload, not restart, to test.",
		verify:    "Run pg_ctl reload through normal operations, then use pg_hba_file_rules and ss -tlnp to verify the effective rules.",
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		severity:  check.Critical,
		patterns:  pgHBA,
		ref:       check.Ref{Title: "PostgreSQL, The pg_hba.conf File", URL: "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html"},
		evaluateSys: func(ctx context.Context, s sys.System, _ []collect.ConfigFile) (bool, []string) {
			rules, _ := pgHBARules(ctx, s)
			network, _ := pgHBAEvaluate(rules)
			return len(network) > 0, network
		},
		partial: func(ctx context.Context, s sys.System) bool {
			_, complete := pgHBARules(ctx, s)
			return !complete
		},
	})
	check.Register(&check.Check{
		ID:        "NET-DB-024",
		Title:     "PostgreSQL Trust Authentication for Local Connections",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		Category:  check.CatIdentity,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "pg_hba.conf lets every local account connect as any database role without a password.",
		Rationale: "With trust on the Unix socket or on loopback, any local user, and any compromised local service, can connect as any role including the superuser. It is reachable only from the machine itself, so it is rated lower than trust for network clients.",
		Detection: "Reads pg_hba.conf of every cluster (/etc/postgresql/<version>/<cluster> and /var/lib/pgsql) rule by rule, with the files its include, include_if_exists and include_dir lines name under those folders, and flags the trust method on local (Unix socket) rules and on host rules limited to loopback or samehost. Quoted database and user names are read as one field. Trust for network clients is rated by NET-DB-004.",
		Fix:       "Use peer for local socket rules and scram-sha-256 for loopback host rules, then reload PostgreSQL. Caution: make sure the postgres operating system account can still connect with peer before removing trust.",
		Verify:    "SELECT type, address, auth_method FROM pg_hba_file_rules WHERE auth_method = 'trust';  should return no rows.",
		Refs:      []check.Ref{{Title: "PostgreSQL, Trust Authentication", URL: "https://www.postgresql.org/docs/current/auth-trust.html"}, {Title: "PostgreSQL, The pg_hba.conf File", URL: "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html"}},
		Standards: check.Standards{CWE: []string{"CWE-306"}, OWASP: []string{"A07:2025"}, NIST: []string{"IA-2", "AC-3"}, CISTopic: "Database authentication method"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			fs, refused := collect.ReadConfigsGap(ctx, s, pgHBA...)
			if len(fs) == 0 {
				if len(refused) > 0 {
					return []check.Result{check.IncompleteR(strings.Join(refused, ", "), collect.LinkGapMessage, refused...)}
				}
				return []check.Result{check.SkipR(strings.Join(pgHBA, ", "), "pg_hba.conf was not found")}
			}
			rules, complete := pgHBARules(ctx, s)
			if _, local := pgHBAEvaluate(rules); len(local) > 0 {
				return []check.Result{check.FailR(fs[0].Path, "Local connections are trusted without a password", local...)}
			}
			if len(refused) > 0 {
				return []check.Result{check.IncompleteR(fs[0].Path, collect.LinkGapMessage, refused...)}
			}
			if !complete || anyIncomplete(fs) {
				return []check.Result{check.IncompleteR(fs[0].Path, "Configuration input was truncated, or an include line of pg_hba.conf could not be followed")}
			}
			return []check.Result{check.PassR(fs[0].Path, "No local or loopback rule uses trust")}
		},
	})
	registerConfig(configRule{
		id:        "NET-DB-005",
		title:     "MySQL or MariaDB Unsafe Network Options",
		summary:   "MySQL or MariaDB enables local file loading, skips grants, or listens broadly with networking enabled.",
		rationale: "These options can bypass authorization, expand file access, or expose the database to untrusted networks.",
		detection: "Parses the MySQL and MariaDB option files, including mysql.conf.d, mariadb.conf.d, conf.d and my.cnf.d, and reads the server sections for local_infile, skip-grant-tables, skip-networking, and bind-address. A bind-address of 0.0.0.0, * or :: counts as every interface.",
		fix:       "Disable local_infile and skip-grant-tables. Bind to 127.0.0.1 or enable skip-networking when TCP access is unnecessary.",
		verify:    "Inspect SHOW VARIABLES through an approved administrator session and confirm the listening address locally.",
		cvss:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		severity:  check.High,
		patterns:  mysqlFiles,
		ref:       check.Ref{Title: "MySQL Server Security Guidelines", URL: "https://dev.mysql.com/doc/refman/8.4/en/security-guidelines.html"},
		evaluate: func(fs []collect.ConfigFile) (bool, []string) {
			grants := anyMySQL(fs, "skip-grant-tables", func(v string) bool { return !isOff(strings.TrimSpace(v)) })
			broad := anyMySQL(fs, "bind-address", func(v string) bool {
				for _, a := range listTokens(v) {
					if a == "0.0.0.0" || a == "*" || a == "::" {
						return true
					}
				}
				return false
			})
			bad := anyMySQL(fs, "local_infile", func(v string) bool { return isOn(strings.TrimSpace(v)) }) || grants || broad && !skipNetworking(fs)
			return bad, mysqlEvidence(fs, "local_infile", "skip-grant-tables", "skip-networking", "bind-address")
		},
	})
	registerConfig(configRule{
		id:        "NET-DB-006",
		title:     "Memcached UDP or Broad Listen Address",
		summary:   "Memcached enables UDP or listens on a non-loopback address.",
		rationale: "Unauthenticated Memcached exposure can disclose cached data and UDP mode has been abused for amplification attacks.",
		detection: "Parses memcached.conf (one option per line) and /etc/sysconfig/memcached (OPTIONS and UDP_PORT) for -U or UDP_PORT and -l. Options are case-sensitive: -U is the UDP port and -u is the account memcached runs as, which is not judged. A UDP port other than 0 fails; a listen address fails unless every address is loopback (127.0.0.1, ::1 or localhost); no -l at all means every interface and fails. The actual values are the evidence.",
		fix:       "Set UDP_PORT=0 or -U 0 and bind with -l 127.0.0.1. Use a firewall for any explicitly required clients.",
		verify:    "Confirm ss -ltnup shows Memcached only on loopback and no UDP port 11211.",
		cvss:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		severity:  check.High,
		patterns:  []string{"/etc/memcached.conf", "/etc/sysconfig/memcached"},
		ref:       check.Ref{Title: "memcached Configuration", URL: "https://docs.memcached.org/serverguide/configuring/"},
		evaluate:  memcachedEvaluate,
	})
	registerConfig(configRule{
		id:        "NET-DB-007",
		title:     "Elasticsearch Security and Network Binding",
		summary:   "Elasticsearch binds beyond loopback while its security features are off.",
		rationale: "An exposed Elasticsearch cluster without authentication can disclose, alter, or delete indexed data.",
		detection: "Parses elasticsearch.yml for xpack.security.enabled, network.host and http.host. Security counts as off when the setting is false, or when it is not set and the installed package is older than 8.0 (the default is true from 8.0). It fails when security is off and a host value is not loopback. An unset host is the default of loopback. Security off on loopback only passes with a note.",
		fix:       "Set xpack.security.enabled true, bind network.host to loopback or an approved private interface, require TLS, and filter access.",
		verify:    "Use the local node configuration API with approved credentials and confirm port 9200 is not broadly exposed.",
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		severity:  check.Critical,
		patterns:  []string{"/etc/elasticsearch/elasticsearch.yml"},
		ref:       check.Ref{Title: "Elasticsearch Security Settings", URL: "https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/security-settings"},
		evaluateSys: func(ctx context.Context, s sys.System, fs []collect.ConfigFile) (bool, []string) {
			return elasticEvaluate(fs, majorOf(packageVersion(ctx, s, "elasticsearch")))
		},
	})
}

// lastValue returns the last value of the first key that is set.
func lastValue(fs []collect.ConfigFile, keys ...string) (string, bool) {
	v := values(fs, keys...)
	if len(v) == 0 {
		return "", false
	}
	return strings.TrimSpace(v[len(v)-1]), true
}

// redisEvaluate judges whether Redis can be used from the network without a
// password. Evidence names users, never their secrets.
func redisEvaluate(fs []collect.ConfigFile) (bool, []string) {
	var ev []string
	bind, bindSet := lastValue(fs, "bind")
	var addrs []string
	for _, a := range strings.Fields(bind) {
		addrs = append(addrs, strings.TrimPrefix(a, "-")) // "-::1" is an optional address
	}
	loopback := bindSet && allLoopback(addrs)
	if bindSet {
		ev = append(ev, "bind "+bind)
	} else {
		ev = append(ev, "bind is not set: Redis listens on every interface")
	}
	pm, pmSet := lastValue(fs, "protected-mode")
	protected := !pmSet || !strings.EqualFold(pm, "no")
	if pmSet {
		ev = append(ev, "protected-mode "+pm)
	} else {
		ev = append(ev, "protected-mode is not set: the default is yes")
	}
	pass, _ := lastValue(fs, "requirepass")
	hasAuth := pass != "" || len(values(fs, "aclfile")) > 0
	nopass := false
	for _, u := range values(fs, "user") {
		f := strings.Fields(u)
		if len(f) == 0 {
			continue
		}
		on, np, secret := false, false, false
		for _, w := range f[1:] {
			switch {
			case w == "on":
				on = true
			case w == "off":
				on = false
			case w == "nopass":
				np = true
			case strings.HasPrefix(w, ">") || strings.HasPrefix(w, "#"):
				secret = true
			}
		}
		switch {
		case on && np:
			nopass = true
			ev = append(ev, "user "+f[0]+" is on with nopass")
		case on && secret:
			hasAuth = true
			ev = append(ev, "user "+f[0]+" has a password")
		}
	}
	if !hasAuth {
		ev = append(ev, "no requirepass, ACL file or ACL user with a password")
	}
	switch {
	case loopback:
		return false, ev
	case nopass:
		return true, ev
	case !hasAuth && !protected:
		return true, ev
	case !hasAuth:
		ev = append(ev, "protected mode limits passwordless access to loopback and Unix sockets")
	}
	return false, ev
}

func mongoEvaluate(fs []collect.ConfigFile) (bool, []string) {
	ev := evidence(fs, "authorization", "bindip", "bindipall")
	auth, _ := lastValue(fs, "authorization", "security.authorization")
	enabled := strings.EqualFold(auth, "enabled")
	broad := false
	if v, ok := lastValue(fs, "bindipall", "net.bindipall"); ok && truthy(v) {
		broad = true
	}
	if v, ok := lastValue(fs, "bindip", "net.bindip"); ok {
		if !allLoopback(listTokens(v)) {
			broad = true
		}
	} else {
		ev = append(ev, "bindIp is not set: the default is localhost")
	}
	if !enabled {
		ev = append(ev, "authorization is not enabled")
	}
	return broad && !enabled, ev
}

// pgRule is one pg_hba.conf record: its type and the fields after it.
type pgRule struct {
	file, typ string
	f         []string // database, user, then address and method (host) or method (local)
}

func (r pgRule) String() string { return r.file + ": " + r.typ + " " + strings.Join(r.f, " ") }

// pgFields splits one pg_hba.conf line as PostgreSQL does: on white space,
// with a double-quoted field ("my db") kept whole, and # starting a comment
// outside quotes.
func pgFields(line string) []string {
	var out []string
	var cur strings.Builder
	quoted, have := false, false
	flush := func() {
		if have {
			out = append(out, cur.String())
		}
		cur.Reset()
		have = false
	}
	for _, r := range line {
		switch {
		case r == '"':
			quoted, have = !quoted, true
		case quoted:
			cur.WriteRune(r)
		case r == '#':
			flush()
			return out
		case r == ' ' || r == '\t' || r == '\r':
			flush()
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	flush()
	return out
}

// pgHBARoots are the folders an include line of pg_hba.conf may point into.
var pgHBARoots = []string{"/etc/postgresql/", "/var/lib/pgsql/"}

// pgHBARules reads every pg_hba.conf and the files its include,
// include_if_exists and include_dir lines name (PostgreSQL 16 and later),
// to a bounded depth and count and only under the PostgreSQL folders.
// complete is false when a file was truncated or an include was not read.
func pgHBARules(ctx context.Context, s sys.System) (rules []pgRule, complete bool) {
	files, complete := readTexts(ctx, s, pgHBA...)
	seen := map[string]bool{}
	var read func(f confText, depth int)
	read = func(f confText, depth int) {
		seen[f.Path] = true
		for _, line := range strings.Split(strings.ReplaceAll(strings.ReplaceAll(f.Text, "\\\n", " "), "\r\n", "\n"), "\n") {
			fl := pgFields(line)
			if len(fl) < 2 {
				continue
			}
			typ := strings.ToLower(fl[0])
			if typ != "include" && typ != "include_if_exists" && typ != "include_dir" {
				rules = append(rules, pgRule{file: f.Path, typ: typ, f: fl[1:]})
				continue
			}
			target := fl[1]
			if !strings.HasPrefix(target, "/") {
				target = path.Join(path.Dir(f.Path), target)
			}
			target = path.Clean(target)
			inside := false
			for _, root := range pgHBARoots {
				inside = inside || strings.HasPrefix(target, root)
			}
			if !inside || depth >= 3 || len(seen) >= 30 {
				complete = false
				continue
			}
			if typ == "include_dir" {
				target += "/*.conf"
			}
			more, ok := readTexts(ctx, s, target)
			complete = complete && ok
			if len(more) == 0 && typ == "include" {
				complete = false // a named file that could not be read
			}
			for _, m := range more {
				if !seen[m.Path] && !strings.HasPrefix(path.Base(m.Path), ".") {
					read(m, depth+1)
				}
			}
		}
	}
	for _, f := range files {
		read(f, 0)
	}
	return rules, complete
}

// pgHBAEvaluate judges pg_hba.conf rules. network lists rules that let
// network clients in with no password (trust, or ident, which believes the
// client machine); local lists trust on sockets and loopback. A rule that
// lets every address attempt a password or certificate login is not a
// finding here: that exposure belongs to the listener and firewall checks.
func pgHBAEvaluate(rules []pgRule) (network, local []string) {
	for _, r := range rules {
		fl := r.f
		switch r.typ {
		case "local":
			if len(fl) >= 3 && strings.EqualFold(fl[2], "trust") {
				local = append(local, r.String())
			}
		case "host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc":
			if len(fl) < 4 {
				continue
			}
			addr, method := strings.ToLower(fl[2]), strings.ToLower(fl[3])
			// "address netmask method": an address without a prefix
			// length is followed by its mask.
			if mask := net.ParseIP(fl[3]); len(fl) >= 5 && mask != nil && net.ParseIP(fl[2]) != nil {
				m := net.IPMask(mask.To16())
				if v4 := mask.To4(); v4 != nil {
					m = net.IPMask(v4)
				}
				ones, _ := m.Size()
				addr, method = addr+"/"+strconv.Itoa(ones), strings.ToLower(fl[4])
			}
			loop := pgAddrScope(addr)
			switch {
			case method == "trust" && loop:
				local = append(local, r.String())
			case method == "trust":
				network = append(network, r.String()+" (trust for network clients)")
			case method == "ident" && !loop:
				network = append(network, r.String()+" (ident accepts the user name the client machine reports, with no password)")
			}
		}
	}
	return network, local
}

// pgAddrScope reports whether a pg_hba.conf address is loopback only
// (including samehost, the server's own addresses).
func pgAddrScope(addr string) bool {
	switch addr {
	case "samehost", "localhost":
		return true
	}
	if ip, n, err := net.ParseCIDR(addr); err == nil {
		ones, _ := n.Mask.Size()
		return ip.IsLoopback() && ones >= 8
	}
	if ip := net.ParseIP(addr); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// elasticEvaluate judges elasticsearch.yml. major is the installed major
// version, or 0 when unknown.
func elasticEvaluate(fs []collect.ConfigFile, major int) (bool, []string) {
	ev := evidence(fs, "xpack.security.enabled", "network.host", "http.host")
	off := false
	if v, ok := lastValue(fs, "xpack.security.enabled"); ok {
		off = !truthy(v)
	} else if major > 0 && major < 8 {
		off = true
		ev = append(ev, "xpack.security.enabled is not set and Elasticsearch "+strconv.Itoa(major)+" defaults to false")
	} else {
		ev = append(ev, "xpack.security.enabled is not set: the default is true from Elasticsearch 8.0")
	}
	broad := false
	for _, v := range values(fs, "network.host", "http.host") {
		for _, h := range listTokens(strings.Trim(strings.TrimSpace(v), "[]")) {
			h = strings.ToLower(strings.Trim(h, `"'`))
			if !strings.HasPrefix(h, "_local") && !loopbackHost(h) {
				broad = true
			}
		}
	}
	return off && broad, ev
}

// packageVersion returns the installed version of a dpkg or rpm package, or
// "" when the package is absent or the package database is unreadable.
func packageVersion(ctx context.Context, s sys.System, name string) string {
	if r, err := s.ReadFile(ctx, "/var/lib/dpkg/status"); err == nil {
		for _, block := range strings.Split(string(r.Data), "\n\n") {
			m := map[string]string{}
			for _, l := range strings.Split(block, "\n") {
				if k, v, ok := strings.Cut(l, ":"); ok && !strings.HasPrefix(l, " ") {
					m[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			if m["Package"] == name && collect.DpkgInstalled(m["Status"]) {
				return m["Version"]
			}
		}
	}
	if out, err := s.Run(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if n, ver, ok := strings.Cut(l, "\t"); ok && n == name {
				if _, v, ok := strings.Cut(ver, ":"); ok {
					return v
				}
				return ver
			}
		}
	}
	return ""
}

// memcachedEvaluate judges memcached's listen addresses and UDP port, quoting
// the values it saw.
func memcachedEvaluate(fs []collect.ConfigFile) (bool, []string) {
	var listen, udp, ev []string
	for _, f := range fs {
		for _, k := range slices.Sorted(maps.Keys(f.Values)) {
			for _, v := range f.Values[k] {
				v = strings.Trim(strings.TrimSpace(v), `"'`)
				switch k {
				case "-l":
					listen = append(listen, v)
				case "-U", "udp_port":
					if k == "udp_port" {
						k = "UDP_PORT"
					}
					udp = append(udp, v)
				case "options":
					flds := strings.Fields(v)
					for i := 0; i+1 < len(flds); i++ {
						switch flds[i] {
						case "-l":
							listen = append(listen, flds[i+1])
						case "-U":
							udp = append(udp, flds[i+1])
						}
					}
				default:
					continue
				}
				ev = append(ev, f.Path+": "+k+" "+v)
			}
		}
	}
	bad := false
	if len(listen) == 0 {
		bad = true
		ev = append(ev, "no -l listen address: memcached listens on every interface")
	}
	for _, l := range listen {
		for _, a := range strings.Split(l, ",") {
			a = strings.TrimSpace(a)
			if i := strings.LastIndex(a, ":"); i > 0 && strings.Count(a, ":") == 1 {
				a = a[:i] // 127.0.0.1:11211
			}
			if a != "127.0.0.1" && a != "::1" && a != "localhost" {
				bad = true
			}
		}
	}
	for _, u := range udp {
		if strings.TrimSpace(u) != "0" {
			bad = true
		}
	}
	return bad, ev
}

// dataCWE gives each data service check the weakness it actually detects:
// missing authentication on an insecure default, unsafe sharing permissions,
// amplification, information exposure or an unintended relay.
var dataCWE = map[string][]string{
	"NET-DB-002": {"CWE-306", "CWE-1188"}, // Redis
	"NET-DB-003": {"CWE-306", "CWE-1188"}, // MongoDB
	"NET-DB-004": {"CWE-306", "CWE-1188"}, // PostgreSQL trust
	"NET-DB-005": {"CWE-306", "CWE-1188"}, // MySQL skip-grant-tables, local_infile
	"NET-DB-006": {"CWE-406", "CWE-1188"}, // memcached UDP amplification
	"NET-DB-007": {"CWE-306", "CWE-1188"}, // Elasticsearch
	"NET-DB-008": {"CWE-732", "CWE-306"},  // NFS exports
	"NET-DB-009": {"CWE-732", "CWE-306"},  // Samba guest
	"NET-DB-010": {"CWE-406"},             // open recursion
	"NET-DB-011": {"CWE-497"},             // zone transfer
	"NET-DB-012": {"CWE-441"},             // open relay
	"NET-DB-013": {"CWE-319", "CWE-523"},  // cleartext mail authentication
}

func dataStandards(id string) check.Standards {
	st := check.Standards{CWE: dataCWE[id], OWASP: []string{"A02:2025"}, NIST: []string{"AC-3", "CM-6", "SC-7"}, CISTopic: "Secure data service configuration"}
	switch id {
	case "NET-DB-006", "NET-DB-010":
		st.NIST = []string{"SC-5", "CM-6", "SC-7"}
	case "NET-DB-013":
		st.OWASP = []string{"A04:2025"}
		st.NIST = []string{"SC-8", "IA-5(1)"}
		st.ASVS = []string{"12.3.1"}
	}
	if len(st.CWE) == 0 {
		st.CWE = []string{"CWE-1188"}
	}
	return st
}
