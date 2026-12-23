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
	for _, tc := range []struct {
		name string
		cmds map[string]string
		want check.Status
	}{
		{"no systemd", nil, check.Skip},
		{"ufw active and enabled", map[string]string{"ufw status verbose": ufwOn, "systemctl is-enabled ufw": "enabled", "systemctl is-enabled nftables": "disabled"}, check.Pass},
		{"ufw active, service disabled", map[string]string{"ufw status verbose": ufwOn, "systemctl is-enabled ufw": "disabled"}, check.Fail},
		{"firewalld running, service masked", map[string]string{"firewall-cmd --state": "running", "systemctl is-enabled firewalld": "masked"}, check.Fail},
		{"ufw service enabled but ufw off, nftables in use", map[string]string{"ufw status verbose": "Status: inactive", "systemctl is-enabled ufw": "enabled", "systemctl is-enabled nftables": "enabled"}, check.Pass},
		{"ufw and nftables both load rules", map[string]string{"ufw status verbose": ufwOn, "systemctl is-enabled ufw": "enabled", "systemctl is-enabled nftables": "enabled"}, check.Fail},
		{"iptables and netfilter-persistent are one manager", map[string]string{"systemctl is-enabled iptables": "enabled", "systemctl is-enabled netfilter-persistent": "enabled"}, check.Pass},
		{"rules now, nothing enabled", map[string]string{"iptables -S": dropAll, "systemctl is-enabled nftables": "disabled"}, check.Incomplete},
		{"no firewall at all", map[string]string{"systemctl is-enabled nftables": "disabled"}, check.Skip},
	} {
		f := &sys.Fake{Commands: tc.cmds, Files: map[string]string{"/proc/net/ip_tables_names": "filter\n"}, Infos: map[string]sys.FileInfo{}}
		got := check.Get("NET-FW-007").Run(context.Background(), f)[0]
		if got.Status != tc.want {
			t.Errorf("%s: got %s %s %q, want %s", tc.name, got.Status, got.Message, got.Evidence, tc.want)
		}
	}
}
