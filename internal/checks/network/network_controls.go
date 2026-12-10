package network

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

func init() {
	check.Register(&check.Check{
		ID:        "NET-FW-002",
		Title:     "IPv6 Listeners Without IPv6 Firewall",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatNetwork,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Network-reachable IPv6 listeners exist without a default-deny IPv6 firewall policy.",
		Rationale: "An IPv4-only firewall does not protect IPv6 services, creating an alternate path that bypasses intended filtering.",
		Detection: "Parses /proc/net/tcp6 and udp6, then inspects nft list ruleset and ip6tables -S for an input chain that drops unmatched traffic: a drop policy, or a final rule that drops or rejects everything left over. In nftables only a table of family ip6 or inet counts, because an ip table filters IPv4 only. A listing command is started only when the kernel side it reads is already loaded (iptables and ufw when /proc/net/ip_tables_names lists the filter table, ip6tables when /proc/net/ip6_tables_names does, nft when nf_tables is in the running kernel), because listing rules can otherwise make the kernel load a firewall module; a firewall whose tables are not loaded has no rules to read.",
		Fix:       "Apply equivalent default-deny filtering for IPv6 with nftables or ip6tables and explicitly allow required services. Caution: allow SSH and ICMPv6 neighbour discovery and router messages before applying the default deny, or remote IPv6 sessions and IPv6 connectivity are cut.",
		Verify:    "Run ip6tables -S and nft list ruleset, then confirm the input chain has a default drop or reject policy.",
		Refs:      []check.Ref{{Title: "NIST SP 800-119, Guidelines for the Secure Deployment of IPv6", URL: "https://csrc.nist.gov/pubs/sp/800/119/final"}},
		Standards: check.Standards{CWE: []string{"CWE-923"}, NIST: []string{"SC-7"}},
		Run:       runIPv6Firewall})
	check.Register(&check.Check{
		ID:        "NET-SVC-003",
		Title:     "Network Time Service Amplification Risk",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatNetwork,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
		Summary:   "NTP or chrony serves broad clients or permits legacy monitoring commands that can amplify traffic.",
		Rationale: "Internet-reachable time services with broad client access or legacy mode 6 or 7 controls can be abused for reflection and amplification.",
		Detection: "When UDP port 123 is network-reachable, reads ntp.conf (ntpd or NTPsec) and chrony.conf without comments. For ntpd the restrict default line is read flag by flag and must carry noquery or ignore; a missing default line fails. chrony is judged by its own directives: an allow for every address fails, and so does cmdallow for every address together with a non-loopback bindcmdaddress.",
		Fix:       "Bind the time daemon to required interfaces, restrict clients to explicit networks, disable monitoring, and use noquery or equivalent controls.",
		Verify:    "Confirm UDP port 123 is filtered from untrusted networks and review the daemon's effective access restrictions.",
		Refs:      []check.Ref{{Title: "CISA Alert TA14-013A, NTP Amplification Attacks Using CVE-2013-5211", URL: "https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-cve-2013-5211"}, {Title: "chrony Documentation - Access Control", URL: "https://chrony-project.org/doc/4.6/chrony.conf.html"}, {Title: "NTPsec Documentation, Access Control Commands", URL: "https://docs.ntpsec.org/latest/ntp_conf.html"}},
		Standards: check.Standards{CWE: []string{"CWE-406"}, NIST: []string{"SC-5", "SC-7"}},
		Run:       runNTP})
}

func runIPv6Firewall(ctx context.Context, s sys.System) []check.Result {
	ls, err := collect.Listeners(s)
	if err != nil {
		return []check.Result{check.IncompleteR("/proc/net", "Socket tables were unreadable or partial")}
	}
	has6 := false
	for _, l := range ls {
		if strings.HasSuffix(l.Proto, "6") && l.Public() {
			has6 = true
		}
	}
	if !has6 {
		return []check.Result{check.SkipR("IPv6", "No network-reachable IPv6 listener was found")}
	}
	nftRead := false
	out, nftErr := collect.NFTRuleset(ctx, s)
	if nftErr == nil {
		nftRead = true
		// Only a table of family ip6 or inet filters IPv6: a drop policy in
		// an ip table says nothing about IPv6.
		if _, v6 := collect.NFTInputDeny(out); v6 {
			return []check.Result{check.PassR("IPv6 firewall", "nftables drops unmatched IPv6 input traffic (ip6 or inet table)")}
		}
	}
	out, ip6Err := collect.IP6TablesList(ctx, s)
	if ip6Err == nil {
		if collect.IPTablesInputDeny(out) {
			return []check.Result{check.PassR("IPv6 firewall", "ip6tables drops unmatched input traffic")}
		}
		return []check.Result{check.FailR("IPv6 firewall", "IPv6 listeners exist but ip6tables does not drop unmatched input traffic")}
	}
	if nftRead {
		return []check.Result{check.FailR("IPv6 firewall", "IPv6 listeners exist but no ip6 or inet nftables input chain drops unmatched traffic")}
	}
	if errors.Is(nftErr, collect.ErrNotLoaded) && errors.Is(ip6Err, collect.ErrNotLoaded) {
		// Neither nf_tables nor the ip6tables tables are in the kernel, so
		// there is nothing to read and nothing filtering: the same verdict
		// NET-FW-001 gives for IPv4.
		return []check.Result{check.FailR("IPv6 firewall", "IPv6 listeners exist but no IPv6 firewall rules are loaded (nftables, ip6tables)")}
	}
	return []check.Result{check.IncompleteR("IPv6 firewall", "IPv6 listeners exist but firewall state could not be read")}
}

func runNTP(ctx context.Context, s sys.System) []check.Result {
	ls, err := collect.Listeners(s)
	if err != nil {
		return []check.Result{check.IncompleteR("/proc/net", "Socket tables were unreadable or partial")}
	}
	public := false
	for _, l := range ls {
		if l.Port == 123 && l.Public() {
			public = true
		}
	}
	if !public {
		return []check.Result{check.SkipR("UDP 123", "No network-reachable time service was found")}
	}
	files, complete := readTexts(ctx, s, "/etc/ntp.conf", "/etc/ntpsec/ntp.conf", "/etc/chrony/chrony.conf", "/etc/chrony.conf")
	if len(files) == 0 {
		return []check.Result{check.IncompleteR("NTP configuration", "UDP 123 is reachable but daemon configuration was not readable")}
	}
	var bad, notes []string
	for _, f := range files {
		var b, n []string
		if strings.Contains(f.Path, "chrony") {
			b, n = chronyEvaluate(f.Text)
		} else {
			b, n = ntpEvaluate(f.Text)
		}
		for _, x := range b {
			bad = append(bad, f.Path+": "+x)
		}
		for _, x := range n {
			notes = append(notes, f.Path+": "+x)
		}
	}
	p := textPaths(files)
	if len(bad) > 0 {
		return []check.Result{check.FailR(p, "Time service access controls allow amplification-prone queries", bad...)}
	}
	if !complete {
		return []check.Result{check.IncompleteR(p, "Time service configuration was truncated")}
	}
	return []check.Result{check.PassR(p, "Time service query access is restricted", notes...)}
}

// ntpEvaluate reads the restrict lines of ntp.conf (ntpd and NTPsec). The
// default rule must carry noquery or ignore, which stops the mode 6 and 7
// monitoring queries used for amplification. No default rule at all leaves
// those queries open to everyone.
func ntpEvaluate(text string) (bad, notes []string) {
	defaults := 0
	for _, line := range stripHash(text) {
		f := strings.Fields(strings.ToLower(line))
		if len(f) < 2 || f[0] != "restrict" {
			continue
		}
		args := f[1:]
		for len(args) > 0 && (args[0] == "-4" || args[0] == "-6") {
			args = args[1:]
		}
		if len(args) == 0 {
			continue
		}
		isDefault := args[0] == "default" || (args[0] == "0.0.0.0" || args[0] == "::") && len(args) >= 3 && args[1] == "mask" && (args[2] == "0.0.0.0" || args[2] == "::")
		if !isDefault {
			continue
		}
		defaults++
		ok := false
		for _, flag := range args[1:] {
			ok = ok || flag == "noquery" || flag == "ignore"
		}
		if !ok {
			bad = append(bad, line+" (no noquery or ignore)")
		}
	}
	if defaults == 0 {
		bad = append(bad, "no restrict default line: monitoring queries are answered for every client")
	}
	return bad, notes
}

// chronyEvaluate reads chrony.conf. chrony has no noquery flag: it serves
// time only to clients named by allow, and answers monitoring commands only
// on loopback unless bindcmdaddress and cmdallow open them.
func chronyEvaluate(text string) (bad, notes []string) {
	broad := func(args []string) bool {
		if len(args) == 0 {
			return true // a bare allow means every address
		}
		for _, a := range args {
			if a == "all" && len(args) == 1 {
				return true
			}
			if _, n, err := net.ParseCIDR(a); err == nil {
				if ones, _ := n.Mask.Size(); ones == 0 {
					return true
				}
			}
			if a == "0/0" || a == "::/0" {
				return true
			}
		}
		return false
	}
	cmdOpen, cmdBind, allows := "", "", 0
	for _, line := range stripHash(text) {
		f := strings.Fields(strings.ToLower(line))
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "allow":
			allows++
			if broad(f[1:]) {
				bad = append(bad, line+" (serves time to every address)")
			}
		case "cmdallow":
			if broad(f[1:]) {
				cmdOpen = line
			}
		case "bindcmdaddress":
			if len(f) > 1 && !strings.HasPrefix(f[1], "/") && !loopbackHost(f[1]) {
				cmdBind = line
			}
		}
	}
	if cmdOpen != "" && cmdBind != "" {
		bad = append(bad, cmdOpen+" with "+cmdBind+" (monitoring commands are answered for every address)")
	}
	if allows == 0 {
		notes = append(notes, "no allow directive: chrony does not serve time to other machines")
	}
	return bad, notes
}
