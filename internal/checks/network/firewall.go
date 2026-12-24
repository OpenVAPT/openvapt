package network

import (
	"context"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

func init() {
	check.Register(&check.Check{
		ID:        "NET-FW-001",
		Title:     "No Active Host Firewall",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
		Summary:   "Checks whether a host firewall (nftables, iptables, ufw or firewalld) is filtering incoming traffic.",
		Rationale: "A default-deny host firewall is a safety net: a service that is installed or misconfigured by mistake is still not reachable from the internet.",
		Detection: "Runs read-only status commands in order: ufw status verbose, firewall-cmd --state, nft list ruleset, iptables -S. Passes when ufw has a deny or reject incoming default, or when the nftables or iptables input chain drops unmatched traffic: a drop policy, or a final rule with no match that drops or rejects (the form firewalld and the RHEL iptables service use). Chains reached by jump or goto are followed. An nftables chain with a drop policy does not pass when a rule with no match accepts every packet before the policy is reached. firewalld is judged through the rules it generates. A listing command is started only when the kernel side it reads is already loaded (iptables and ufw when /proc/net/ip_tables_names lists the filter table, ip6tables when /proc/net/ip6_tables_names does, nft when nf_tables is in the running kernel), because listing rules can otherwise make the kernel load a firewall module; a firewall whose tables are not loaded has no rules to read.",
		Fix:       "Ubuntu: ufw default deny incoming && ufw allow OpenSSH && ufw allow 80,443/tcp && ufw enable . RHEL family: systemctl enable --now firewalld . Always allow SSH before enabling, or you will lock yourself out.",
		Verify:    "ufw status verbose  or  firewall-cmd --list-all  or  nft list ruleset",
		Refs: []check.Ref{{Title: "NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy", URL: "https://csrc.nist.gov/pubs/sp/800/41/r1/final"},
			{Title: "nftables wiki", URL: "https://wiki.nftables.org/wiki-nftables/index.php/Main_Page"}},
		Standards: check.Standards{CWE: []string{"CWE-923"}, NIST: []string{"SC-7"}, CISTopic: "Host-based firewall configured"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			out, ufwErr := collect.UFWStatus(ctx, s)
			if ufwErr == nil && strings.Contains(strings.ToLower(out), "status: active") {
				l := strings.ToLower(out)
				if strings.Contains(l, "default: deny (incoming)") || strings.Contains(l, "default: reject (incoming)") {
					return []check.Result{check.PassR("firewall", "ufw has a default-deny incoming policy")}
				}
				return []check.Result{check.FailR("firewall", "ufw is active but its incoming default policy is not deny or reject")}
			}
			firewalld := false
			if out, err := s.Run(ctx, "firewall-cmd", "--state"); err == nil && strings.TrimSpace(out) == "running" {
				firewalld = true
			}
			by := "nftables"
			if firewalld {
				by = "firewalld (nftables rules)"
			}
			nftInput := false
			out, nftErr := collect.NFTRuleset(ctx, s)
			if nftErr == nil {
				nftInput = strings.Contains(out, "hook input")
				if v4, _ := collect.NFTInputDeny(out); v4 {
					return []check.Result{check.PassR("firewall", by+" drops unmatched input traffic")}
				}
			}
			ipt, iptErr := collect.IPTablesList(ctx, s)
			if iptErr == nil && collect.IPTablesInputDeny(ipt) {
				return []check.Result{check.PassR("firewall", "iptables drops unmatched input traffic")}
			}
			switch {
			case firewalld && nftInput:
				return []check.Result{check.FailR("firewall", "firewalld is running but its rules accept unmatched input traffic (a zone with target ACCEPT)")}
			case firewalld:
				return []check.Result{check.IncompleteR("firewall", "firewalld is running, but its rules could not be read to confirm that unmatched input traffic is dropped")}
			case nftInput:
				return []check.Result{check.FailR("firewall", "nftables has an input chain but it does not drop unmatched traffic")}
			case collect.Unlisted(ufwErr) && iptErr != nil || // ufw only writes iptables rules
				collect.Unlisted(nftErr) || collect.Unlisted(iptErr):
				return []check.Result{check.IncompleteR("firewall", "The firewall rules could not be read, so it is not known whether a firewall is active (run as root)")}
			case iptErr == nil:
				return []check.Result{check.FailR("firewall", "iptables does not drop unmatched input traffic (policy ACCEPT and no final drop or reject rule)")}
			}
			return []check.Result{check.FailR("firewall", "No active host firewall detected (ufw, firewalld, nftables, iptables)")}
		},
	})
}
