package network

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// firewallUnits are the services that load firewall rules at boot.
var firewallUnits = []string{"ufw", "firewalld", "nftables", "iptables", "netfilter-persistent"}

// bootStates asks systemctl is-enabled about each firewall unit. A unit that
// does not exist, or a machine without systemd, gives no entry.
func bootStates(ctx context.Context, s sys.System) map[string]string {
	out := map[string]string{}
	for _, u := range firewallUnits {
		// is-enabled exits non-zero for a disabled unit, so the words count.
		text, _ := s.Run(ctx, "systemctl", "is-enabled", u)
		switch w := strings.TrimSpace(text); w {
		case "enabled", "disabled", "masked", "static", "indirect", "generated", "enabled-runtime", "masked-runtime":
			out[u] = w
		}
	}
	return out
}

func init() {
	check.Register(&check.Check{
		ID: "NET-FW-007", Title: "Firewall Not Loaded at Boot or Managed Twice", Domain: check.DomainNetwork,
		Severity: check.Medium, Category: check.CatNetwork, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
		Summary:   "Checks that the firewall in use starts again after a reboot, and that two firewall services do not overwrite each other.",
		Rationale: "Firewall rules live in the kernel and are gone after a restart unless a service loads them. A server can look protected for a year and come back from a kernel update with every port open. Two services that both load rules at boot are as risky: the one that starts last can erase the rules of the other.",
		Detection: "Runs the allow-listed systemctl is-enabled for ufw, firewalld, nftables, iptables and netfilter-persistent, and uses the firewall status that NET-FW-001 reads. Fails when ufw or firewalld is active now but its service is disabled or masked, and when two of these services that each replace the rule set are enabled. ufw counts as enabled only when it is also active, because Ubuntu enables its service even when ufw is off. Incomplete when nftables or iptables rules filter traffic now and none of these services is enabled, because another service or script may load them, and when the state of ufw or the rules cannot be read.",
		Fix:       "Enable the service you use, for example  systemctl enable ufw  or  systemctl enable firewalld . Keep one manager: move the rules you need into it, then  systemctl disable  the other, without --now, because stopping nftables or iptables also deletes the rules that are in force. Do this with a second way into the server ready, and check the rules after the next planned restart.",
		Verify:    "systemctl is-enabled ufw firewalld nftables iptables netfilter-persistent  shows one enabled service, the one in use.",
		Refs: []check.Ref{{Title: "systemctl(1), Linux man-pages", URL: "https://man7.org/linux/man-pages/man1/systemctl.1.html"},
			{Title: "NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy", URL: "https://csrc.nist.gov/pubs/sp/800/41/r1/final"}},
		Standards: check.Standards{CWE: []string{"CWE-923"}, NIST: []string{"SC-7", "CM-6"}, CISTopic: "A single firewall configuration utility is in use and enabled"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			state := bootStates(ctx, s)
			if len(state) == 0 {
				return []check.Result{check.SkipR("firewall", "systemd reports none of the known firewall services")}
			}
			ufw, unknown := false, []string{}
			out, err := collect.UFWStatus(ctx, s)
			switch {
			case err == nil:
				ufw = strings.Contains(strings.ToLower(out), "status: active")
			case state["ufw"] == "enabled" && !errors.Is(err, collect.ErrNotLoaded):
				// Ubuntu enables the service even when ufw is off, so without
				// the status nobody can tell whether it loads anything.
				unknown = append(unknown, "ufw status could not be read")
			}
			firewalld := false
			if out, err := s.Run(ctx, "firewall-cmd", "--state"); err == nil {
				firewalld = strings.TrimSpace(out) == "running"
			}
			off := func(u string) bool {
				return state[u] == "disabled" || strings.HasPrefix(state[u], "masked")
			}
			var bad, on []string
			for _, u := range firewallUnits {
				if state[u] == "enabled" && (u != "ufw" || ufw) {
					on = append(on, u)
				}
			}
			if ufw && off("ufw") {
				bad = append(bad, "ufw is active now, but its service is "+state["ufw"]+", so it does not load at boot")
			}
			if firewalld && off("firewalld") {
				bad = append(bad, "firewalld is running now, but its service is "+state["firewalld"]+", so it does not start at boot")
			}
			// iptables and netfilter-persistent load the same kind of rule
			// file; the pair is redundant, not a conflict of managers.
			managers := map[string]bool{}
			for _, u := range on {
				if u == "netfilter-persistent" {
					u = "iptables"
				}
				managers[u] = true
			}
			if len(managers) > 1 {
				sort.Strings(on)
				bad = append(bad, "more than one firewall service starts at boot: "+strings.Join(on, ", "))
			}
			if len(bad) > 0 {
				return []check.Result{check.FailR("firewall", "The firewall may not be in force after a restart", bad...)}
			}
			if len(unknown) > 0 {
				return []check.Result{check.IncompleteR("firewall", "Whether the firewall loads at boot could not be decided (run as root)", unknown...)}
			}
			filtering := false
			if out, err := collect.NFTRuleset(ctx, s); err == nil {
				filtering, _ = collect.NFTInputDeny(out)
			} else if !errors.Is(err, collect.ErrNotLoaded) {
				unknown = append(unknown, "the nftables rules could not be read")
			}
			if out, err := collect.IPTablesList(ctx, s); err == nil {
				filtering = filtering || collect.IPTablesInputDeny(out)
			} else if !errors.Is(err, collect.ErrNotLoaded) {
				unknown = append(unknown, "the iptables rules could not be read")
			}
			if len(on) > 0 {
				// ufw and firewalld are known to be in force. The others load a
				// rule file, which can be empty.
				if on[0] == "ufw" || on[0] == "firewalld" && firewalld || filtering {
					return []check.Result{check.PassR("firewall", on[0]+" loads the firewall at boot, and no other firewall service does")}
				}
				if len(unknown) > 0 {
					return []check.Result{check.IncompleteR("firewall", on[0]+" is enabled at boot, but whether it loads any filter rules could not be read (run as root)", unknown...)}
				}
				return []check.Result{check.SkipR("firewall", on[0]+" is enabled at boot, but no rule filters incoming traffic now (see NET-FW-001)")}
			}
			if filtering || ufw || firewalld {
				return []check.Result{check.IncompleteR("firewall", "Firewall rules are in force now, but no known firewall service is enabled to load them at boot")}
			}
			if len(unknown) > 0 {
				return []check.Result{check.IncompleteR("firewall", "The firewall rules could not be read (run as root)", unknown...)}
			}
			return []check.Result{check.SkipR("firewall", "No firewall is in force (see NET-FW-001)")}
		},
	})
}
