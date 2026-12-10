package network

import (
	"context"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

func fwStatus(t *testing.T, id string, f *sys.Fake) check.Status {
	t.Helper()
	collect.MarkNetfilterLoaded(f)
	rs := check.Get(id).Run(context.Background(), f)
	if len(rs) != 1 {
		t.Fatalf("%s: want one result, got %+v", id, rs)
	}
	return rs[0].Status
}

const nftFirewalld = "table inet firewalld {\n chain filter_INPUT {\n  type filter hook input priority filter + 10; policy accept;\n  ct state { established, related } accept\n  iifname \"lo\" accept\n  jump filter_INPUT_ZONES\n  reject with icmpx admin-prohibited\n }\n chain filter_INPUT_ZONES {\n  goto filter_IN_public\n }\n chain filter_IN_public {\n  tcp dport 22 accept\n }\n}\n"

// B3: only a drop of unmatched input traffic counts, in whichever form the
// firewall front end writes it.
func TestHostFirewallDefaultDenyForms(t *testing.T) {
	cases := []struct {
		name string
		cmds map[string]string
		want check.Status
	}{
		{"unrelated drop in forward chain", map[string]string{"nft list ruleset": "table inet f {\n chain input {\n  type filter hook input priority 0; policy accept;\n }\n chain forward {\n  type filter hook forward priority 0; policy drop;\n }\n}\n"}, check.Fail},
		{"nft policy drop", map[string]string{"nft list ruleset": "table inet f {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n"}, check.Pass},
		{"firewalld final reject", map[string]string{"firewall-cmd --state": "running\n", "nft list ruleset": nftFirewalld}, check.Pass},
		{"firewalld unreadable rules", map[string]string{"firewall-cmd --state": "running\n"}, check.Incomplete},
		{"iptables-services final reject", map[string]string{"iptables -S": "-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n"}, check.Pass},
		{"iptables accept policy", map[string]string{"iptables -S": "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 23 -j DROP\n"}, check.Fail},
		{"ufw app profile rules", map[string]string{"ufw status verbose": "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp (OpenSSH)           ALLOW IN    Anywhere\n"}, check.Pass},
	}
	for _, c := range cases {
		if got := fwStatus(t, "NET-FW-001", &sys.Fake{Commands: c.cmds}); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

// M5: an IPv4-only nftables table does not protect IPv6 listeners.
func TestIPv6FirewallNeedsIPv6Family(t *testing.T) {
	v6 := procTCP([2]string{"00000000000000000000000000000000", "01BB"})
	sockets := func(cmds map[string]string) *sys.Fake {
		return &sys.Fake{Files: map[string]string{"/proc/net/tcp": procTCP(), "/proc/net/tcp6": v6, "/proc/net/udp": procTCP(), "/proc/net/udp6": procTCP()}, Commands: cmds}
	}
	chain := " chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n"
	if got := fwStatus(t, "NET-FW-002", sockets(map[string]string{"nft list ruleset": "table ip filter {\n" + chain})); got != check.Fail {
		t.Errorf("ip table only: got %s, want fail", got)
	}
	for _, fam := range []string{"ip6", "inet"} {
		if got := fwStatus(t, "NET-FW-002", sockets(map[string]string{"nft list ruleset": "table " + fam + " filter {\n" + chain})); got != check.Pass {
			t.Errorf("%s table: got %s, want pass", fam, got)
		}
	}
	if got := fwStatus(t, "NET-FW-002", sockets(map[string]string{"nft list ruleset": nftFirewalld})); got != check.Pass {
		t.Errorf("firewalld inet table: got %s, want pass", got)
	}
	if got := fwStatus(t, "NET-FW-002", sockets(map[string]string{"ip6tables -S": "-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp6-adm-prohibited\n"})); got != check.Pass {
		t.Errorf("ip6tables final reject: got %s, want pass", got)
	}
	// No firewall module in the kernel at all: nothing filters IPv6, which is
	// a failure, not a gap in what could be read.
	rs := check.Get("NET-FW-002").Run(context.Background(), sockets(nil))
	if len(rs) != 1 || rs[0].Status != check.Fail || !strings.Contains(rs[0].Message, "no IPv6 firewall rules are loaded") {
		t.Errorf("no firewall module loaded: want fail, got %+v", rs)
	}
	// A module is loaded but its rules cannot be listed: that stays a gap.
	unread := sockets(nil)
	unread.Files["/proc/net/ip6_tables_names"] = "filter\n"
	if rs := check.Get("NET-FW-002").Run(context.Background(), unread); len(rs) != 1 || rs[0].Status != check.Incomplete {
		t.Errorf("ip6tables loaded but unreadable: want incomplete, got %+v", rs)
	}
}
