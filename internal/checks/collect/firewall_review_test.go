package collect

import (
	"context"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

// B1 and M3: dash options keep their case, and a white-space separated line
// is never split at a later colon or equals sign.
func TestParseKVCaseAndWhitespaceFirst(t *testing.T) {
	m := ParseKV("-u memcache\n-U 0\n-l ::1\nbind ::1\nbind 127.0.0.1 ::1\nrequirepass a:b=c\nKey = Value\nother: x\nnet.ipv4.ip_forward=1\nENV_PATH PATH=/usr/bin\n")
	cases := map[string][]string{
		"-u": {"memcache"}, "-U": {"0"}, "-l": {"::1"}, "bind": {"::1", "127.0.0.1 ::1"}, "requirepass": {"a:b=c"},
		"key": {"Value"}, "other": {"x"}, "net.ipv4.ip_forward": {"1"}, "env_path": {"PATH=/usr/bin"},
	}
	for k, want := range cases {
		got := m[k]
		if len(got) != len(want) {
			t.Errorf("%s = %q, want %q", k, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s[%d] = %q, want %q", k, i, got[i], want[i])
			}
		}
	}
}

// B2: ufw prints application profile rules as "22/tcp (OpenSSH)".
func TestUFWAppProfileSuffix(t *testing.T) {
	got := parseUFW("Status: active\n\nTo                         Action      From\n--                         ------      ----\n" +
		"22/tcp (OpenSSH)           ALLOW IN    Anywhere\n80,443/tcp (Nginx Full)    ALLOW IN    Anywhere\n22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)\n")
	if len(got) != 4 || got[0].Proto != "tcp" || got[0].From != 22 || got[2].From != 443 || got[3].Proto != "tcp" || !got[3].Any() {
		t.Fatalf("ufw application rules: %+v", got)
	}
	if !got[0].Covers("tcp", 22) || !got[3].Covers("tcp6", 22) {
		t.Error("application profile rule does not cover its port")
	}
}

const firewalldNFT = `table inet firewalld {
	set trusted {
		type ipv4_addr
		elements = { 192.0.2.1,
			     192.0.2.2 }
	}
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state { established, related } accept
		ct status dnat accept
		iifname "lo" accept
		ct state invalid drop
		jump filter_INPUT_ZONES
		reject with icmpx admin-prohibited
	}
	chain filter_FORWARD {
		type filter hook forward priority filter + 10; policy accept;
		reject with icmpx admin-prohibited
	}
	chain filter_INPUT_ZONES {
		ip saddr 10.0.0.0/8 goto filter_IN_internal
		goto filter_IN_public
	}
	chain filter_IN_internal {
		tcp dport 5432 accept
	}
	chain filter_IN_public {
		jump filter_IN_public_allow
		meta l4proto { icmp, ipv6-icmp } accept
	}
	chain filter_IN_public_allow {
		tcp dport 22 ct state { new, untracked } accept
		tcp dport 9090 ct state { new, untracked } accept
	}
}`

// B3: firewalld keeps policy accept on its base chain, ends it with a
// reject, and puts the allow rules in zone chains reached by jump and goto.
func TestFirewalldNFT(t *testing.T) {
	deny, rules := parseNFT(firewalldNFT)
	if !deny {
		t.Error("the final reject of filter_INPUT is a default deny")
	}
	if len(rules) != 3 || rules[0].From != 5432 || rules[0].Source != "10.0.0.0/8" || rules[1].From != 22 || !rules[1].Any() || rules[2].From != 9090 {
		t.Fatalf("zone chain rules: %+v", rules)
	}
	f := &sys.Fake{Commands: map[string]string{"nft list ruleset": firewalldNFT}}
	MarkNetfilterLoaded(f)
	fw := ReadFirewall(context.Background(), f)
	if fw.Engine != "nftables" || !fw.DefaultDeny || len(fw.Rules) != 3 {
		t.Errorf("ReadFirewall on firewalld rules: %+v", fw)
	}
	// A trusted zone accepts everything: no default deny.
	open := "table inet firewalld {\n chain filter_INPUT {\n  type filter hook input priority filter + 10; policy accept;\n  jump filter_INPUT_ZONES\n  reject with icmpx admin-prohibited\n }\n chain filter_INPUT_ZONES {\n  goto filter_IN_trusted\n }\n chain filter_IN_trusted {\n  accept\n }\n}"
	deny, rules = parseNFT(open)
	if deny || len(rules) != 1 || !rules[0].Any() || !rules[0].Covers("tcp", 3306) {
		t.Errorf("trusted zone: deny=%v rules=%+v", deny, rules)
	}
}

// M5: the table family decides which protocol a default deny covers.
func TestNFTInputDenyPerFamily(t *testing.T) {
	chain := " chain input {\n  type filter hook input priority 0; policy drop;\n }\n}"
	for _, c := range []struct {
		table  string
		v4, v6 bool
	}{{"table ip filter {\n", true, false}, {"table ip6 filter {\n", false, true}, {"table inet filter {\n", true, true}, {"table bridge filter {\n", false, false}} {
		if v4, v6 := NFTInputDeny(c.table + chain); v4 != c.v4 || v6 != c.v6 {
			t.Errorf("%q: got v4=%v v6=%v", c.table, v4, v6)
		}
	}
	// A drop in another chain, or a conditional drop, is not a default deny.
	if v4, _ := NFTInputDeny("table inet f {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 23 drop\n }\n chain forward {\n  type filter hook forward priority 0; policy drop;\n }\n}"); v4 {
		t.Error("unrelated or conditional drop was read as default deny")
	}
}

// B3: the RHEL iptables-services default ends INPUT with a REJECT rule, and
// firewalld's iptables backend keeps its rules in jumped chains.
func TestIPTablesTerminalRejectAndJumps(t *testing.T) {
	rhel := "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p icmp -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n" +
		"-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n-A FORWARD -j REJECT --reject-with icmp-host-prohibited\n"
	deny, rules := parseIPTablesFull(rhel)
	if !deny || len(rules) != 1 || rules[0].From != 22 {
		t.Fatalf("iptables-services default: deny=%v rules=%+v", deny, rules)
	}
	if !IPTablesInputDeny(rhel) || IPTablesInputDeny("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 23 -j DROP\n-A FORWARD -j DROP\n") {
		t.Error("IPTablesInputDeny misjudged a terminal or conditional rule")
	}
	zones := "-P INPUT ACCEPT\n-N IN_public\n-N IN_public_allow\n-N INPUT_ZONES\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -j INPUT_ZONES\n" +
		"-A INPUT -m comment --comment \"final rule\" -j REJECT --reject-with icmp-host-prohibited\n-A INPUT_ZONES -s 10.0.0.0/8 -g IN_public\n-A IN_public -j IN_public_allow\n-A IN_public_allow -p tcp -m tcp --dport 8443 -m conntrack --ctstate NEW,UNTRACKED -j ACCEPT\n"
	deny, rules = parseIPTablesFull(zones)
	if !deny || len(rules) != 1 || rules[0].From != 8443 || rules[0].Source != "10.0.0.0/8" {
		t.Errorf("jumped chains: deny=%v rules=%+v", deny, rules)
	}
}

// M6: a source set or range restricts a rule with a port as well, and a
// match on every address restricts nothing.
func TestFirewallSourceSetsAndRanges(t *testing.T) {
	ipt := parseIPTables("-A INPUT -p tcp --dport 3306 -m set --match-set trusted src -j ACCEPT\n-A INPUT -p tcp -m iprange --src-range 192.0.2.1-192.0.2.9 --dport 5432 -j ACCEPT\n-A INPUT -s 0.0.0.0/0 -p tcp --dport 6379 -j ACCEPT\n")
	if len(ipt) != 3 || ipt[0].Source != "ipset trusted" || ipt[1].Source != "range 192.0.2.1-192.0.2.9" || !ipt[2].Any() {
		t.Errorf("iptables sources: %+v", ipt)
	}
	_, nft := parseNFT("chain input {\n type filter hook input priority 0; policy drop;\n ip saddr 0.0.0.0/0 tcp dport 3306 accept\n ip6 saddr ::/0 tcp dport 5432 accept\n ip saddr @trusted tcp dport 6379 accept\n}")
	if len(nft) != 3 || !nft[0].Any() || !nft[1].Any() || nft[2].Source != "set @trusted" {
		t.Errorf("nftables sources: %+v", nft)
	}
}
