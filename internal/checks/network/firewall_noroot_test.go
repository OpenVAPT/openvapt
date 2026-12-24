package network

import (
	"context"
	"errors"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/sys"
)

// refusing answers every firewall listing the way the tools do without root.
type refusing struct{ *sys.Fake }

func (r refusing) Run(ctx context.Context, name string, args ...string) (string, error) {
	switch name {
	case "ufw", "nft", "iptables", "ip6tables":
		return "", errors.New("exit status 1")
	}
	return r.Fake.Run(ctx, name, args...)
}

// Rules that an ordinary user may not list are not a missing firewall.
func TestFirewallThatCannotBeListed(t *testing.T) {
	f := lab.Hardened()
	names := lab.Hardened()
	names.Denied = map[string]bool{"/proc/net/ip_tables_names": true, "/proc/net/ip6_tables_names": true}
	delete(names.Files, "/sys/module/nf_tables")
	delete(names.Infos, "/sys/module/nf_tables")
	for what, s := range map[string]sys.System{"commands": refusing{f}, "table lists": refusing{names}} {
		for _, id := range []string{"NET-FW-001", "NET-FW-002", "NET-FW-003", "NET-FW-004", "NET-FW-006"} {
			for _, r := range check.Get(id).Run(t.Context(), s) {
				if r.Status == check.Pass || r.Status == check.Fail {
					t.Errorf("%s with refused %s: %s %s", id, what, r.Status, r.Message)
				}
			}
		}
	}
}

// With nothing loaded and nothing refused there is no firewall.
func TestNoFirewallAtAll(t *testing.T) {
	if r := check.Get("NET-FW-001").Run(t.Context(), &sys.Fake{}); r[0].Status != check.Fail {
		t.Errorf("got %s %s", r[0].Status, r[0].Message)
	}
}

// iptables answers and accepts everything: that decides, whatever ufw says, and
// tools that are not installed are no reason for doubt.
func TestOpenPolicyIsAFinding(t *testing.T) {
	for name, ufw := range map[string]error{"ufw fails": errors.New("exit status 1"), "no ufw": sys.ErrNotFound} {
		s := &openPolicy{&sys.Fake{Files: map[string]string{"/proc/net/ip_tables_names": "filter\n"}}, ufw}
		if r := check.Get("NET-FW-001").Run(t.Context(), s); r[0].Status != check.Fail {
			t.Errorf("%s: %s %s", name, r[0].Status, r[0].Message)
		}
	}
}

type openPolicy struct {
	*sys.Fake
	ufw error
}

func (o *openPolicy) Run(_ context.Context, name string, _ ...string) (string, error) {
	switch name {
	case "iptables":
		return "-P INPUT ACCEPT\n", nil
	case "ufw":
		return "", o.ufw
	}
	return "", sys.ErrNotFound
}
