package network

import (
	"context"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// smbProtocolRank orders the SMB dialects smb.conf accepts for
// "server min protocol". Everything below SMB2 is the SMB1 family.
var smbProtocolRank = map[string]int{"core": 0, "coreplus": 1, "lanman1": 2, "lanman2": 3, "nt1": 4, "smb2": 5, "smb2_02": 5, "smb2_10": 6, "smb2_22": 7, "smb2_24": 7, "smb3": 8, "smb3_00": 8, "smb3_02": 9, "smb3_10": 10, "smb3_11": 10}

// sambaEvaluate judges guest access and the minimum SMB dialect.
func sambaEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		mapGuest := ""
		var guestShares []string
		for _, sec := range parseINI(f.Text) {
			if v, ok := sec.get("guest ok", "public"); ok && truthy(v) {
				name := sec.Name
				if name == "" {
					name = "global"
				}
				guestShares = append(guestShares, name)
			}
			if sec.Name != "global" && sec.Name != "" {
				continue
			}
			if v, ok := sec.get("map to guest"); ok {
				mapGuest = strings.ToLower(v)
			}
			if v, ok := sec.get("server min protocol", "min protocol"); ok {
				if rank, known := smbProtocolRank[strings.ToLower(v)]; known && rank < smbProtocolRank["smb2"] {
					bad = append(bad, f.Path+": server min protocol = "+v+" allows the SMB1 family")
				}
			}
		}
		for _, name := range guestShares {
			msg := f.Path + ": [" + name + "] allows guest access"
			if strings.HasPrefix(mapGuest, "bad") {
				msg += ", and map to guest = " + mapGuest + " turns failed logins into guest sessions"
			}
			bad = append(bad, msg)
		}
		if len(guestShares) == 0 && strings.HasPrefix(mapGuest, "bad") {
			notes = append(notes, f.Path+": map to guest = "+mapGuest+" is set, but no share allows guest access")
		}
	}
	return bad, notes
}

// exportsEvaluate reads /etc/exports style files: a path followed by
// client(options) entries. An entry with no client name, or the client *,
// exports to every host.
func exportsEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		text := strings.ReplaceAll(f.Text, "\\\n", " ")
		for _, line := range stripHash(text) {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			var why []string
			if len(fields) == 1 {
				why = append(why, "no client list, so every host")
			}
			defaults := ""
			for _, c := range fields[1:] {
				if strings.HasPrefix(c, "-") {
					defaults = strings.TrimPrefix(c, "-")
					continue
				}
				host, opts, _ := strings.Cut(c, "(")
				opts = strings.TrimSuffix(opts, ")")
				if host == "" || host == "*" {
					why = append(why, "exported to every host")
				}
				for _, o := range strings.Split(defaults+","+opts, ",") {
					switch strings.TrimSpace(o) {
					case "no_root_squash":
						why = append(why, "no_root_squash")
					case "insecure":
						why = append(why, "insecure")
					}
				}
			}
			if len(why) > 0 {
				bad = append(bad, f.Path+": "+line+" ("+strings.Join(dedupeStrings(why), ", ")+")")
			}
		}
	}
	return bad, notes
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range in {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// bindRecursionEvaluate judges open recursion per file: recursion is on (the
// default), the ACL that governs it admits every address, and named does not
// listen on loopback only. With no ACL at all BIND limits recursion to
// localnets and localhost, which is not open.
func bindRecursionEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		all := bindStrip(f.Text)
		opts := bindOptions(all)
		if v, ok := bindValue(opts, "recursion"); ok && (v == "no" || v == "false" || v == "0") {
			continue
		}
		var acl [][]string
		name := ""
		for _, stmt := range []string{"allow-recursion", "allow-query-cache"} {
			if l := bindLists(all, stmt); len(l) > 0 {
				acl, name = l, stmt
				break
			}
		}
		if acl == nil {
			if l := bindLists(opts, "allow-query"); len(l) > 0 {
				acl, name = l, "allow-query"
			}
		}
		if acl == nil {
			if strings.TrimSpace(opts) != "" {
				notes = append(notes, f.Path+": recursion is on with no allow-recursion, so BIND limits it to localnets and localhost")
			}
			continue
		}
		open := false
		for _, l := range acl {
			open = open || bindAny(l)
		}
		if !open {
			continue
		}
		if bindLoopbackOnly(opts) {
			notes = append(notes, f.Path+": "+name+" admits any, but named listens on loopback only")
			continue
		}
		bad = append(bad, f.Path+": recursion is on and "+name+" admits any client")
	}
	return bad, notes
}

// bindLoopbackOnly reports whether both listen-on and listen-on-v6 are set
// and name only loopback addresses (or none).
func bindLoopbackOnly(opts string) bool {
	for _, stmt := range []string{"listen-on", "listen-on-v6"} {
		lists := bindLists(opts, stmt)
		if len(lists) == 0 {
			return false // the default is every address
		}
		for _, l := range lists {
			for _, t := range l {
				if t != "none" && t != "localhost" && !loopbackHost(t) {
					return false
				}
			}
		}
	}
	return true
}

func bindTransferEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		for _, l := range bindLists(bindStrip(f.Text), "allow-transfer") {
			if bindAny(l) {
				bad = append(bad, f.Path+": allow-transfer { "+strings.Join(l, "; ")+"; }")
			}
		}
	}
	return bad, notes
}

// postfixDeniesRelay reports whether a restriction list refuses mail for
// other domains before anything permits it unconditionally.
func postfixDeniesRelay(list string) bool {
	for _, t := range listTokens(strings.ToLower(list)) {
		switch t {
		case "permit":
			return false
		case "reject_unauth_destination", "defer_unauth_destination", "reject", "defer", "defer_if_permit":
			return true
		}
	}
	return false
}

// postfixExpand replaces $name and ${name} references once.
func postfixExpand(m map[string]string, v string) string {
	var out []string
	for _, t := range listTokens(v) {
		if strings.HasPrefix(t, "$") {
			out = append(out, m[strings.ToLower(strings.Trim(t, "${}"))])
			continue
		}
		out = append(out, t)
	}
	return strings.Join(out, " ")
}

func postfixRelayEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		m := postfixConf(f.Text)
		relay, set := m["smtpd_relay_restrictions"]
		rcpt := postfixExpand(m, m["smtpd_recipient_restrictions"])
		switch {
		case !set:
			notes = append(notes, f.Path+": smtpd_relay_restrictions is not set; the default since Postfix 2.10 ends with defer_unauth_destination")
		case postfixDeniesRelay(postfixExpand(m, relay)), postfixDeniesRelay(rcpt):
		default:
			bad = append(bad, f.Path+": neither smtpd_relay_restrictions nor smtpd_recipient_restrictions refuses mail for other domains (reject_unauth_destination or defer_unauth_destination)")
		}
		for _, n := range listTokens(strings.ToLower(m["mynetworks"])) {
			if n == "0.0.0.0/0" || n == "::/0" || n == "[::]/0" {
				bad = append(bad, f.Path+": mynetworks trusts every address ("+n+")")
			}
		}
	}
	return bad, notes
}

// mailCleartextEvaluate judges Postfix and Dovecot files by name.
func mailCleartextEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		if strings.Contains(f.Path, "/postfix/") {
			m := postfixConf(f.Text)
			only, set := m["smtpd_tls_auth_only"]
			sasl := truthy(m["smtpd_sasl_auth_enable"])
			level := strings.ToLower(m["smtpd_tls_security_level"])
			switch {
			case truthy(only), level == "encrypt":
			case set:
				bad = append(bad, f.Path+": smtpd_tls_auth_only = "+only)
			case sasl:
				bad = append(bad, f.Path+": smtpd_sasl_auth_enable = yes while smtpd_tls_auth_only is not set (the default is no)")
			default:
				notes = append(notes, f.Path+": SMTP authentication is not enabled in main.cf")
			}
			continue
		}
		for _, line := range stripHash(f.Text) {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k, v = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
			// Dovecot 2.4 renamed disable_plaintext_auth to auth_allow_cleartext.
			if k == "disable_plaintext_auth" && v == "no" || k == "auth_allow_cleartext" && v == "yes" {
				bad = append(bad, f.Path+": "+k+" = "+v)
			}
		}
	}
	return bad, notes
}

func init() {
	check.Register(&check.Check{
		ID:        "NET-DB-008",
		Title:     "Unsafe NFS Export Options",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatData,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "NFS exports are open to every host or use no_root_squash or insecure.",
		Rationale: "These export options can grant untrusted clients filesystem access or preserve remote root privileges.",
		Detection: "Reads /etc/exports and /etc/exports.d/*.exports, ignores comments, and reads each line as a path followed by client(options) entries. It flags the client *, an entry with no client name, and the options no_root_squash and insecure.",
		Fix:       "Restrict every export to explicit client CIDRs, use root_squash, remove insecure, and reload exports.",
		Verify:    "Run exportfs -v during approved administration and confirm only intended networks and options appear.",
		Refs:      []check.Ref{{Title: "Linux exports(5)", URL: "https://man7.org/linux/man-pages/man5/exports.5.html"}},
		Standards: dataStandards("NET-DB-008"),
		Run:       textRun([]string{"/etc/exports", "/etc/exports.d/*.exports"}, "NFS exports are open to every host or use no_root_squash or insecure.", "No weak export option was found", exportsEvaluate),
	})
	check.Register(&check.Check{
		ID:        "NET-DB-009",
		Title:     "Unsafe Samba Guest or SMB1 Configuration",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatData,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Samba has a share that allows guest access, or allows the SMB1 protocol family.",
		Rationale: "Guest shares weaken accountability, while SMB1 lacks modern protocol protections and has a long history of severe flaws.",
		Detection: "Parses smb.conf as an ini file: comments starting with # or ; are ignored, and spacing, letter case and the synonyms public and min protocol are honoured. It flags every section with guest ok = yes, and a server min protocol below SMB2 (CORE, COREPLUS, LANMAN1, LANMAN2, NT1). map to guest = Bad User is reported with a guest share, and noted when no share allows guests.",
		Fix:       "Set guest ok = no on every share, map to guest = Never, and server min protocol = SMB2_02 or newer. Review each share ACL.",
		Verify:    "Run testparm -s during approved administration and confirm the effective values.",
		Refs:      []check.Ref{{Title: "Samba smb.conf Manual", URL: "https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html"}},
		Standards: dataStandards("NET-DB-009"),
		Run:       textRun([]string{"/etc/samba/smb.conf"}, "Samba allows guest access to a share or allows SMB1.", "No guest share or SMB1 setting was found", sambaEvaluate),
	})
	check.Register(&check.Check{
		ID:        "NET-DB-010",
		Title:     "BIND Open Recursion",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatData,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H",
		Summary:   "BIND answers recursive queries from any client.",
		Rationale: "An open recursive resolver can be abused for reflection attacks and permits outsiders to consume resolver resources.",
		Detection: "Reads named.conf without comments. Fails when recursion is on (the default) and the list that governs it (allow-recursion, else allow-query-cache, else allow-query in options) admits any, unless listen-on and listen-on-v6 name loopback addresses only. With none of these lists set, BIND limits recursion to localnets and localhost, which passes with a note.",
		Fix:       "Disable recursion on authoritative-only servers, or set allow-recursion and allow-query-cache to explicit trusted networks.",
		Verify:    "Run named-checkconf and query recursion from an untrusted test network under an approved test plan.",
		Refs:      []check.Ref{{Title: "BIND 9 Administrator Reference Manual - Access Control", URL: "https://bind9.readthedocs.io/en/latest/reference.html#access-control"}},
		Standards: dataStandards("NET-DB-010"),
		Run:       textRun(bindReviewFiles, "BIND answers recursive queries from any client.", "Recursion is off or limited to named clients", bindRecursionEvaluate),
	})
	check.Register(&check.Check{
		ID:        "NET-DB-011",
		Title:     "BIND Zone Transfers Allowed to Any",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatData,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "BIND permits zone transfers to any client.",
		Rationale: "Unrestricted transfers disclose the complete DNS namespace and provide attackers with a detailed target inventory.",
		Detection: "Reads named.conf without comments and parses the address list of every allow-transfer statement. Fails when a list contains any, 0.0.0.0/0 or ::/0. Other statements that contain any, such as listen-on-v6, are not considered.",
		Fix:       "Set allow-transfer to none or explicit secondary server addresses, preferably protected with TSIG.",
		Verify:    "Run named-checkconf and verify AXFR is refused from an unauthorized test host.",
		Refs:      []check.Ref{{Title: "BIND 9 Administrator Reference Manual - allow-transfer", URL: "https://bind9.readthedocs.io/en/latest/reference.html#namedconf-statement-allow-transfer"}},
		Standards: dataStandards("NET-DB-011"),
		Run:       textRun(bindReviewFiles, "BIND permits zone transfers to any client.", "No allow-transfer statement admits any client", bindTransferEvaluate),
	})
	registerMailChecks()
	registerExposureChecks()
}

// bindReviewFiles are the named.conf files read for recursion and transfer
// rules. Debian keeps options and zones in separate files.
var bindReviewFiles = []string{"/etc/bind/named.conf.options", "/etc/bind/named.conf.local", "/etc/bind/named.conf", "/etc/named.conf"}

func registerMailChecks() {
	check.Register(&check.Check{
		ID:        "NET-DB-012",
		Title:     "Postfix Open Relay Controls",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatData,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L",
		Summary:   "Postfix relay restrictions do not refuse mail for other domains, or mynetworks trusts every address.",
		Rationale: "An open relay enables spam and phishing, damages domain reputation, and can expose the host to blocklisting.",
		Detection: "Parses main.cf with continuation lines joined. Passes when smtpd_relay_restrictions is not set (the default since Postfix 2.10 ends with defer_unauth_destination), or when smtpd_relay_restrictions or smtpd_recipient_restrictions contains reject_unauth_destination, defer_unauth_destination, reject or defer before any bare permit. Fails otherwise, and when mynetworks contains 0.0.0.0/0 or ::/0.",
		Fix:       "Set smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination and narrow mynetworks.",
		Verify:    "Run postconf -n during approved administration and perform only an authorized relay test.",
		Refs:      []check.Ref{{Title: "Postfix SMTP Relay and Access Control", URL: "https://www.postfix.org/SMTPD_ACCESS_README.html"}, {Title: "Postfix Configuration Parameters, smtpd_relay_restrictions", URL: "https://www.postfix.org/postconf.5.html#smtpd_relay_restrictions"}},
		Standards: dataStandards("NET-DB-012"),
		Run:       textRun([]string{"/etc/postfix/main.cf"}, "Postfix relay restrictions do not refuse mail for other domains, or mynetworks trusts every address.", "Relay restrictions refuse mail for other domains", postfixRelayEvaluate),
	})
	check.Register(&check.Check{
		ID:        "NET-DB-013",
		Title:     "Mail Cleartext Authentication Allowed",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		Category:  check.CatCrypto,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
		Summary:   "Postfix or Dovecot permits plaintext authentication without requiring TLS.",
		Rationale: "Credentials sent before transport encryption can be observed by any party able to intercept the connection.",
		Detection: "Reads Postfix main.cf and the Dovecot configuration. Postfix fails when smtpd_tls_auth_only is set to no, or when smtpd_sasl_auth_enable is yes while smtpd_tls_auth_only is not set (its default is no) and smtpd_tls_security_level is not encrypt. Dovecot fails on disable_plaintext_auth = no (2.3 and older) or auth_allow_cleartext = yes (2.4 and newer). Authentication enabled only in master.cf is not seen.",
		Fix:       "Set smtpd_tls_auth_only = yes, and disable_plaintext_auth = yes (Dovecot 2.3) or auth_allow_cleartext = no (Dovecot 2.4). Use implicit TLS on ports 465, 993, and 995. NET-MAIL-005 tests whether STARTTLS is offered.",
		Verify:    "Confirm the effective mail configuration and that unauthenticated plaintext sessions do not advertise AUTH.",
		Refs:      []check.Ref{{Title: "Dovecot Authentication Settings", URL: "https://doc.dovecot.org/main/core/config/auth/settings.html"}, {Title: "Postfix Configuration Parameters, smtpd_tls_auth_only", URL: "https://www.postfix.org/postconf.5.html#smtpd_tls_auth_only"}},
		Standards: dataStandards("NET-DB-013"),
		Run:       textRun([]string{"/etc/postfix/main.cf", "/etc/dovecot/dovecot.conf", "/etc/dovecot/conf.d/10-auth.conf", "/etc/dovecot/local.conf"}, "Mail authentication is allowed without TLS", "Plaintext authentication requires TLS", mailCleartextEvaluate),
	})
}

// controlPorts are control planes and remote desktops: reaching one of them
// from the network means administrative control of the host or cluster
// (vendor documentation and the IANA registry). SNMP is not here: it is a
// cleartext protocol and belongs to NET-SVC-001 only, so one socket never
// yields more than one finding per check family.
var controlPorts = map[int]string{2375: "Docker API without TLS", 6443: "Kubernetes API", 10250: "Kubelet API", 2379: "etcd client API", 5900: "VNC", 3389: "RDP"}

// managementPorts are management panels, monitoring exporters and service
// discovery APIs: sensitive telemetry and configuration, usually behind their
// own authentication, so exposure is Medium rather than Critical.
var managementPorts = map[int]string{2376: "Docker API (TLS)", 8500: "Consul HTTP API", 9100: "Prometheus Node Exporter", 15672: "RabbitMQ Management", 10000: "Webmin", 2083: "cPanel", 2087: "WHM"}

func registerExposureChecks() {
	check.Register(&check.Check{
		ID:        "NET-SVC-002",
		Title:     "Control Plane or Remote Desktop Ports Network-Reachable",
		Domain:    check.DomainNetwork,
		Severity:  check.Critical,
		Category:  check.CatNetwork,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Docker API, Kubernetes API, kubelet, etcd, VNC or RDP listen on network-reachable addresses.",
		Rationale: "These services hand out administrative control of the host or the cluster. The unauthenticated Docker API and etcd give code execution or every cluster secret to whoever connects; RDP and VNC are the most attacked remote access services.",
		Detection: "Parses local TCP and UDP socket tables and matches listeners bound to a non-loopback address against the default ports of these control planes and remote desktops. Severity follows the service identity: management panels and exporters are rated separately by NET-SVC-004. The binding (all interfaces, private or public address) is recorded as evidence. No packets are sent.",
		Fix:       "Bind control planes to loopback or a dedicated management address, require mutual TLS or strong authentication, and filter access to approved source networks or a VPN.",
		Verify:    "Review ss -tulpn and the host firewall from a trusted administrative session.",
		Refs:      []check.Ref{{Title: "Docker Protect the Daemon Socket", URL: "https://docs.docker.com/engine/security/protect-access/"}, {Title: "Kubernetes Ports and Protocols", URL: "https://kubernetes.io/docs/reference/networking/ports-and-protocols/"}, {Title: "IANA Service Name and Transport Protocol Port Number Registry", URL: "https://www.iana.org/assignments/service-names-port-numbers"}},
		Standards: check.Standards{CWE: []string{"CWE-1327", "CWE-923"}, OWASP: []string{"A02:2025"}, NIST: []string{"AC-17", "CM-7", "SC-7"}},
		Run:       portListRun(controlPorts, "Control plane or remote desktop ports are network-reachable", "No control plane or remote desktop port is network-reachable"),
	})
	check.Register(&check.Check{
		ID:        "NET-SVC-004",
		Title:     "Management Panel or Monitoring Ports Network-Reachable",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		Category:  check.CatNetwork,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
		Summary:   "Webmin, cPanel, WHM, RabbitMQ Management, Consul, the Docker API with TLS or the Prometheus node exporter listen on network-reachable addresses.",
		Rationale: "Management panels and exporters publish host metrics, service configuration and often a login form. They are a reconnaissance gift and a password guessing target, but they sit behind their own authentication or TLS, so the risk is lower than an open control plane.",
		Detection: "Parses local TCP and UDP socket tables and matches listeners bound to a non-loopback address against the default ports of these management panels, exporters and discovery APIs. The binding (all interfaces, private or public address) is recorded as evidence. No packets are sent.",
		Fix:       "Bind the panel or exporter to 127.0.0.1 or a management address, put it behind a reverse proxy with authentication, or restrict the port to monitoring hosts in the firewall.",
		Verify:    "ss -tulpn shows these ports on 127.0.0.1, ::1 or a management address only.",
		Refs:      []check.Ref{{Title: "Prometheus, Security model", URL: "https://prometheus.io/docs/operating/security/"}, {Title: "IANA Service Name and Transport Protocol Port Number Registry", URL: "https://www.iana.org/assignments/service-names-port-numbers"}},
		Standards: check.Standards{CWE: []string{"CWE-1188", "CWE-1327"}, OWASP: []string{"A02:2025"}, NIST: []string{"AC-17", "CM-7", "SC-7"}},
		Run:       portListRun(managementPorts, "Management panel or monitoring ports are network-reachable", "No management panel or monitoring port is network-reachable"),
	})
}

// portListRun builds the Run function of a check that reports every
// network-reachable listener whose port is in ports.
func portListRun(ports map[int]string, failMsg, passMsg string) func(context.Context, sys.System) []check.Result {
	return func(ctx context.Context, s sys.System) []check.Result {
		ls, err := collect.Listeners(s)
		if err != nil {
			return []check.Result{check.IncompleteR("/proc/net", "Socket tables were unreadable or partial")}
		}
		var ev []string
		owners, _ := collect.SocketOwners(ctx, s)
		for _, l := range ls {
			if n, ok := ports[l.Port]; ok && l.Public() {
				ev = append(ev, l.String()+" "+n+", bound to "+exposure(l)+program(l, owners))
			}
		}
		if len(ev) > 0 {
			return []check.Result{check.FailR("sockets", failMsg, ev...)}
		}
		return []check.Result{check.PassR("sockets", passMsg)}
	}
}
