package network

import (
	"context"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func TestFirewallAtBoot(t *testing.T) {
	const ufwOn = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
	const dropAll = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
	const open = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
	for _, tc := range []struct {
		name   string
		loaded bool // the kernel has iptables tables
		cmds   map[string]string
		want   check.Status
	}{
		{"no systemd", true, nil, check.Skip},
		{"ufw active and enabled", true, map[string]string{"ufw status verbose": ufwOn, "iptables -S": dropAll, "systemctl is-enabled ufw": "enabled", "systemctl is-enabled nftables": "disabled"}, check.Pass},
		{"ufw active, service disabled", true, map[string]string{"ufw status verbose": ufwOn, "systemctl is-enabled ufw": "disabled"}, check.Fail},
		{"firewalld running, service masked", true, map[string]string{"firewall-cmd --state": "running", "systemctl is-enabled firewalld": "masked"}, check.Fail},
		{"firewalld running and enabled", false, map[string]string{"firewall-cmd --state": "running", "systemctl is-enabled firewalld": "enabled"}, check.Pass},
		{"ufw service enabled but ufw off, iptables in use", true, map[string]string{"ufw status verbose": "Status: inactive", "iptables -S": dropAll, "systemctl is-enabled ufw": "enabled", "systemctl is-enabled iptables": "enabled"}, check.Pass},
		{"ufw enabled, status not readable", true, map[string]string{"systemctl is-enabled ufw": "enabled"}, check.Incomplete},
		{"ufw enabled, no table loaded, so it is off", false, map[string]string{"systemctl is-enabled ufw": "enabled"}, check.Skip},
		{"ufw and nftables both load rules", true, map[string]string{"ufw status verbose": ufwOn, "systemctl is-enabled ufw": "enabled", "systemctl is-enabled nftables": "enabled"}, check.Fail},
		{"iptables and netfilter-persistent are one manager", true, map[string]string{"iptables -S": dropAll, "systemctl is-enabled iptables": "enabled", "systemctl is-enabled netfilter-persistent": "enabled"}, check.Pass},
		{"nftables enabled with an empty rule set", false, map[string]string{"systemctl is-enabled nftables": "enabled"}, check.Skip},
		{"iptables enabled, rules not readable", true, map[string]string{"systemctl is-enabled iptables": "enabled"}, check.Incomplete},
		{"rules now, nothing enabled", true, map[string]string{"iptables -S": dropAll, "systemctl is-enabled nftables": "disabled"}, check.Incomplete},
		{"no firewall at all", true, map[string]string{"iptables -S": open, "systemctl is-enabled nftables": "disabled"}, check.Skip},
	} {
		f := &sys.Fake{Commands: tc.cmds, Files: map[string]string{}, Infos: map[string]sys.FileInfo{}}
		if tc.loaded {
			f.Files["/proc/net/ip_tables_names"] = "filter\n"
		}
		got := check.Get("NET-FW-007").Run(context.Background(), f)[0]
		if got.Status != tc.want {
			t.Errorf("%s: got %s %s %q, want %s", tc.name, got.Status, got.Message, got.Evidence, tc.want)
		}
	}
}
