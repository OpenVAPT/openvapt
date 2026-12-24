package collect

import (
	"context"
	"errors"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// ---------- Host firewall rules ----------

// FWRule is one incoming "allow" rule for a port or port range.
type FWRule struct {
	Engine   string // ufw, nftables or iptables
	Proto    string // tcp, udp or "" for both
	From, To int    // port range, inclusive
	Source   string // "anywhere" or the restricted source
	Raw      string // the rule as printed by the tool (no secrets in firewall rules)
}

// Any reports whether the rule admits every source address.
func (r FWRule) Any() bool { return r.Source == "anywhere" }

// Covers reports whether the rule applies to a protocol and port.
func (r FWRule) Covers(proto string, port int) bool {
	return port >= r.From && port <= r.To && (r.Proto == "" || strings.HasPrefix(proto, r.Proto))
}

// Firewall is the host firewall as read from the first engine that answered.
type Firewall struct {
	Engine      string   // "" when no firewall tool answered
	DefaultDeny bool     // incoming traffic is dropped unless a rule allows it
	Rules       []FWRule // allow rules for incoming traffic
	Docker      []string // iptables DOCKER chain rules that accept published container ports
	DockerUser  bool     // the DOCKER-USER chain drops or rejects something
	// DockerUnread is true when Docker is on this machine and its iptables
	// chains could not be read, so that an empty Docker list says nothing.
	DockerUnread bool
	// Unread is true when no engine answered and at least one could not be
	// asked, as without root, so that an empty Engine says nothing.
	Unread bool
}

// ReadFirewall runs the read-only status commands of ufw, nftables and
// iptables, in that order, and parses the incoming allow rules of the first
// active one. firewalld is read through the nftables (or iptables) rules it
// generates: its zone chains are reached by following jump and goto. Docker's iptables chains are read separately, because Docker
// inserts them ahead of ufw and of the INPUT chain.
func ReadFirewall(ctx context.Context, s sys.System) Firewall {
	var fw Firewall
	ipt, iptErr := IPTablesList(ctx, s)
	ufw, ufwErr := UFWStatus(ctx, s)
	nft, nftErr := "", error(nil)
	if ufwErr != nil || !strings.Contains(strings.ToLower(ufw), "status: active") {
		nft, nftErr = NFTRuleset(ctx, s)
	}
	if out, err := ufw, ufwErr; err == nil && strings.Contains(strings.ToLower(out), "status: active") {
		fw.Engine = "ufw"
		l := strings.ToLower(out)
		fw.DefaultDeny = strings.Contains(l, "deny (incoming)") || strings.Contains(l, "reject (incoming)")
		fw.Rules = parseUFW(out)
	} else if out, err := nft, nftErr; err == nil && strings.Contains(out, "hook input") {
		fw.Engine = "nftables"
		fw.DefaultDeny, fw.Rules = parseNFT(out)
	} else if iptErr == nil && (strings.Contains(ipt, "-P INPUT") || strings.Contains(ipt, "-A INPUT")) {
		fw.Engine = "iptables"
		fw.DefaultDeny, fw.Rules = parseIPTablesFull(ipt)
	}
	fw.Unread = fw.Engine == "" && (Unlisted(ufwErr) || Unlisted(nftErr) || Unlisted(iptErr))
	if iptErr == nil {
		for _, line := range strings.Split(ipt, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "-A DOCKER ") && strings.Contains(line, "-j ACCEPT") && strings.Contains(line, "--dport") {
				fw.Docker = append(fw.Docker, line)
			}
			if strings.HasPrefix(line, "-A DOCKER-USER ") && (strings.Contains(line, "-j DROP") || strings.Contains(line, "-j REJECT")) {
				fw.DockerUser = true
			}
		}
	} else if dockerPresent(s) {
		fw.DockerUnread = !errors.Is(iptErr, ErrNotLoaded) || NFTablesLoaded(ctx, s)
	}
	return fw
}

func dockerPresent(s sys.System) bool {
	for _, p := range []string{"/var/run/docker.sock", "/var/lib/docker"} {
		if _, err := s.Stat(p); err == nil || errors.Is(err, fs.ErrPermission) {
			return true
		}
	}
	return false
}

var multiSpace = regexp.MustCompile(`\s{2,}`)

// parseUFW reads the rule table of "ufw status verbose":
//
//	To                         Action      From
//	22/tcp                     ALLOW IN    Anywhere
//	3306                       ALLOW IN    10.0.0.0/8
func parseUFW(out string) []FWRule {
	var rules []FWRule
	// ufw applies the first rule that matches, so a DENY or REJECT from
	// anywhere listed above an ALLOW for the same port wins. denied holds
	// those earlier rules, per address family.
	type denial struct {
		proto    string
		from, to int
		v6       bool
	}
	var denied []denial
	table := false
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "--") {
			table = true
			continue
		}
		if !table || t == "" {
			continue
		}
		cols := multiSpace.Split(t, -1)
		if len(cols) < 3 {
			continue
		}
		action := strings.ToUpper(cols[1])
		if strings.Contains(action, "OUT") || strings.Contains(action, "FWD") {
			continue
		}
		deny := strings.HasPrefix(action, "DENY") || strings.HasPrefix(action, "REJECT")
		if !deny && !strings.HasPrefix(action, "ALLOW") && !strings.HasPrefix(action, "LIMIT") {
			continue
		}
		v6 := strings.Contains(t, "(v6)")
		// "22/tcp (OpenSSH)" and "443/tcp (v6)": the bracketed application
		// profile name or address family is not part of the port.
		to := cols[0]
		if i := strings.Index(to, "("); i >= 0 {
			to = to[:i]
		}
		to = strings.TrimSpace(to)
		onIface := false
		if f := strings.Fields(to); len(f) >= 3 && f[1] == "on" { // "80/tcp on eth0": still incoming
			if f[2] == "lo" {
				continue // loopback only, not reachable from the network
			}
			to, onIface = f[0], true
		}
		proto := ""
		if p, pr, ok := strings.Cut(to, "/"); ok {
			to, proto = p, pr
		}
		if strings.EqualFold(to, "anywhere") {
			to = allPorts // "Anywhere ALLOW IN 10.0.0.5" admits that source on every port
		}
		src := strings.TrimSpace(strings.Replace(cols[2], "(v6)", "", 1))
		if strings.EqualFold(src, "anywhere") {
			src = "anywhere"
		}
	ranges:
		for _, r := range portRanges(to) {
			if deny {
				if src == "anywhere" && !onIface { // a rule for one interface or source does not shadow the rest
					denied = append(denied, denial{proto, r[0], r[1], v6})
				}
				continue
			}
			for _, d := range denied {
				if d.v6 == v6 && (d.proto == "" || d.proto == proto) && d.from <= r[0] && r[1] <= d.to {
					continue ranges // never reached: an earlier rule refuses this port
				}
			}
			rules = append(rules, FWRule{Engine: "ufw", Proto: proto, From: r[0], To: r[1], Source: src, Raw: t})
		}
	}
	return rules
}

var nftDport = regexp.MustCompile(`\b(tcp|udp) dport (\{[^}]*\}|\S+)`)
var nftSaddr = regexp.MustCompile(`\bip6? saddr (!=\s*)?(\{[^}]*\}|\S+)`)
var nftAccept = regexp.MustCompile(`\baccept\b`)
var nftLoopback = regexp.MustCompile(`\biif(name)? "?lo"?(\s|$)`)

// nftIface matches an input interface (iif or iifname) that is not negated.
var nftIface = regexp.MustCompile(`\biif(?:name)? (?:==\s*)?("[^"]+"|\{[^}]*\}|[^\s!=]\S*)`)

// nftChain is one chain of an nftables ruleset.
type nftChain struct {
	family, table, name string
	input               bool // base chain on the input hook
	policyDeny          bool // base chain policy is drop
	rules               []string
}

var nftSkipBlock = regexp.MustCompile(`^(set|map|flowtable|ct helper|ct timeout|ct expectation|counter|quota|limit|secmark|synproxy) \S+ \{$`)

// parseNFTChains splits "nft list ruleset" output into chains, keeping the
// table family (ip, ip6, inet) each chain belongs to. Set, map and other
// object blocks are skipped.
func parseNFTChains(out string) []*nftChain {
	var chains []*nftChain
	var cur *nftChain
	family, table := "", ""
	skip := 0
	body := func(t string) {
		t = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(t), ";"))
		if t == "" || cur == nil {
			return
		}
		if strings.Contains(t, "hook ") || strings.HasPrefix(t, "policy ") {
			if strings.Contains(t, "hook input") {
				cur.input = true
			}
			if strings.Contains(t, "policy drop") || strings.Contains(t, "policy reject") {
				cur.policyDeny = true
			}
			return
		}
		if strings.HasPrefix(t, "type ") {
			return
		}
		cur.rules = append(cur.rules, t)
	}
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if skip > 0 {
			skip += strings.Count(t, "{") - strings.Count(t, "}")
			continue
		}
		switch {
		case strings.HasPrefix(t, "table "):
			f := strings.Fields(strings.TrimSuffix(t, "{"))
			family, table, cur = "ip", "", nil
			if len(f) >= 3 {
				family, table = f[1], f[2]
			} else if len(f) == 2 {
				table = f[1]
			}
		case strings.HasPrefix(t, "chain "):
			name, rest, _ := strings.Cut(strings.TrimPrefix(t, "chain "), "{")
			cur = &nftChain{family: family, table: table, name: strings.TrimSpace(name)}
			chains = append(chains, cur)
			// A chain printed on one line: chain input { type ...; policy drop; }
			if rest = strings.TrimSpace(rest); rest != "" {
				closed := strings.HasSuffix(rest, "}")
				for _, part := range strings.Split(strings.TrimSuffix(rest, "}"), ";") {
					body(part)
				}
				if closed {
					cur = nil
				}
			}
		case cur == nil && nftSkipBlock.MatchString(t):
			skip = 1
		case t == "}":
			if cur != nil {
				cur = nil
			}
		case cur != nil:
			body(t)
		}
	}
	return chains
}

var nftJump = regexp.MustCompile(`\b(jump|goto) (\S+)\s*$`)
var nftNoise = regexp.MustCompile(`\bcounter(?: packets \d+ bytes \d+)?|\blog(?: prefix "[^"]*")?(?: level \w+)?(?: group \d+)?|\bcomment "[^"]*"`)
var nftDenyVerdict = regexp.MustCompile(`^(drop|reject( with .*)?)$`)

// nftBare returns a rule without counters, logging and comments, so a rule
// that matches every packet is left with its verdict only.
func nftBare(rule string) string {
	return strings.Join(strings.Fields(nftNoise.ReplaceAllString(rule, " ")), " ")
}

// nftWalk visits the rules of a chain in order and follows jump and goto
// into other chains of the same table, the way the kernel evaluates them.
// The match of the jumping rule is put in front of every rule reached
// through it, so a rule in a zone chain keeps the interface or source that
// led to it. emit returns true for a verdict that ends evaluation for every
// packet; nftWalk then stops and returns true.
func nftWalk(chains map[string]*nftChain, c *nftChain, prefix string, depth int, emit func(rule string) bool) bool {
	for _, r := range c.rules {
		if m := nftJump.FindStringSubmatchIndex(r); m != nil {
			cond := strings.TrimSpace(r[:m[0]])
			next := chains[c.family+" "+c.table+" "+r[m[4]:m[5]]]
			if next != nil && depth < 16 {
				if nftWalk(chains, next, strings.TrimSpace(prefix+" "+cond), depth+1, emit) {
					return true
				}
			}
			if r[m[2]:m[3]] == "goto" && nftBare(prefix+" "+cond) == "" {
				return false // an unconditional goto never comes back to this chain
			}
			continue
		}
		if emit(strings.TrimSpace(prefix + " " + r)) {
			return true
		}
	}
	return false
}

// nftInput reads every input-hook chain. deny4 and deny6 report whether
// IPv4 and IPv6 input is dropped unless a rule accepts it: a base chain with
// policy drop, or a rule that drops or rejects every packet left over (the
// way firewalld ends its input chain). A rule with no match that accepts
// comes first and makes the chain accept everything, whatever its policy. A table of family ip covers IPv4
// only, ip6 covers IPv6 only and inet covers both.
func nftInput(out string) (deny4, deny6 bool, rules []FWRule) {
	all := parseNFTChains(out)
	byName := map[string]*nftChain{}
	for _, c := range all {
		byName[c.family+" "+c.table+" "+c.name] = c
	}
	for _, c := range all {
		if !c.input {
			continue
		}
		deny := c.policyDeny
		nftWalk(byName, c, "", 0, func(rule string) bool {
			bare := nftBare(rule)
			if nftDenyVerdict.MatchString(bare) {
				deny = true
				return true
			}
			rules = append(rules, nftAcceptRules(rule)...)
			if bare == "accept" {
				// Every packet left over is accepted here, so the chain
				// policy is never reached.
				deny = false
				return true
			}
			return false
		})
		if deny {
			switch c.family {
			case "ip":
				deny4 = true
			case "ip6":
				deny6 = true
			case "inet", "":
				deny4, deny6 = true, true
			}
		}
	}
	return deny4, deny6, rules
}

// NFTInputDeny reports whether an nftables ruleset drops unmatched input
// traffic, separately for IPv4 and IPv6.
func NFTInputDeny(out string) (v4, v6 bool) {
	v4, v6, _ = nftInput(out)
	return v4, v6
}

// parseNFT reads the IPv4 default-deny state and the accept rules of
// input-hook chains, including chains reached by jump or goto.
func parseNFT(out string) (bool, []FWRule) {
	deny, _, rules := nftInput(out)
	return deny, rules
}

// nftAcceptRules turns one input rule into the allow rules it stands for.
func nftAcceptRules(t string) []FWRule {
	var rules []FWRule
	// The verdict may be followed by a comment: tcp dport 22 accept comment "ssh".
	verdict := t
	if i := strings.Index(t, " comment "); i >= 0 {
		verdict = t[:i]
	}
	if !nftAccept.MatchString(verdict) || nftLoopback.MatchString(verdict) || strings.Contains(verdict, "dport !=") {
		return nil
	}
	m := nftDport.FindStringSubmatch(verdict)
	if m == nil {
		// An accept with no destination port admits every port, unless it
		// only matches return traffic, ICMP or another non-port protocol.
		if !nftPortless(verdict) {
			return nil
		}
		m = []string{"", "", allPorts}
	}
	src := "anywhere"
	if sm := nftSaddr.FindStringSubmatch(verdict); sm != nil && sm[1] == "" {
		src = strings.Trim(sm[2], "{} ") // "saddr != X" admits everyone else, so it stays anywhere
		if strings.HasPrefix(src, "@") {
			src = "set " + src
		}
		if src == "0.0.0.0/0" || src == "::/0" {
			src = "anywhere" // a match on every address restricts nothing
		}
	}
	// A port-less accept limited to one non-loopback input interface
	// (a VPN or container bridge) admits only that interface's traffic.
	if src == "anywhere" && m[2] == allPorts {
		if im := nftIface.FindStringSubmatch(verdict); im != nil {
			src = "interface " + strings.Trim(im[1], `"{} `)
		}
	}
	for _, r := range portRanges(strings.Trim(m[2], "{} ")) {
		rules = append(rules, FWRule{Engine: "nftables", Proto: m[1], From: r[0], To: r[1], Source: src, Raw: verdict})
	}
	return rules
}

// iptRule is one ACCEPT rule reached from the INPUT chain: the chain it was
// written in and its match, with the match of every jump that led to it.
type iptRule struct {
	chain string
	match []string
}

// iptMatch returns the tokens of a rule between the chain name and the
// target, without comments, plus the target and whether it is a goto.
func iptMatch(f []string) (match []string, target string, isGoto bool) {
	for i := 2; i < len(f); i++ {
		switch f[i] {
		case "-j", "-g":
			if i+1 < len(f) {
				return match, f[i+1], f[i] == "-g"
			}
			return match, "", false
		case "--comment":
			// A quoted comment may span several tokens.
			if i+1 < len(f) && strings.HasPrefix(f[i+1], `"`) {
				for i++; i < len(f) && !strings.HasSuffix(f[i], `"`); i++ {
				}
			} else {
				i++
			}
			if n := len(match); n >= 2 && match[n-2] == "-m" && match[n-1] == "comment" {
				match = match[:n-2]
			}
		default:
			match = append(match, f[i])
		}
	}
	return match, "", false
}

// iptInput walks the INPUT chain of "iptables -S" output in rule order and
// follows -j and -g into user chains (firewalld zones, ufw chains). It
// returns the ACCEPT rules it reached and whether every packet left over is
// dropped or rejected: a DROP policy, or a final rule with no match whose
// target is DROP or REJECT (the default of the RHEL iptables-services rules).
func iptInput(out string) (deny bool, accepts []iptRule) {
	chains := map[string][][]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) >= 3 && f[0] == "-P" && f[1] == "INPUT":
			deny = f[2] == "DROP" || f[2] == "REJECT"
		case len(f) >= 2 && f[0] == "-N":
			if _, ok := chains[f[1]]; !ok {
				chains[f[1]] = nil
			}
		case len(f) >= 4 && f[0] == "-A":
			chains[f[1]] = append(chains[f[1]], f)
		}
	}
	visited := map[string]bool{}
	var walk func(chain string, prefix []string, depth int) bool
	walk = func(chain string, prefix []string, depth int) bool {
		visited[chain] = true
		for _, f := range chains[chain] {
			match, target, isGoto := iptMatch(f)
			full := append(append([]string{}, prefix...), match...)
			if _, user := chains[target]; user && target != chain {
				if depth < 16 && walk(target, full, depth+1) {
					return true
				}
				if isGoto && len(full) == 0 {
					return false
				}
				continue
			}
			switch target {
			case "ACCEPT":
				accepts = append(accepts, iptRule{chain: chain, match: full})
				if len(full) == 0 {
					return true
				}
			case "DROP", "REJECT":
				if len(full) == 0 {
					deny = true
					return true
				}
			case "RETURN":
				if len(match) == 0 {
					return false
				}
			}
		}
		return false
	}
	walk("INPUT", nil, 0)
	// Rule listings that carry ufw's chains without the INPUT jumps into them.
	var rest []string
	for name := range chains {
		if !visited[name] && (strings.HasPrefix(name, "ufw-user-input") || strings.HasPrefix(name, "ufw-before-input")) {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	for _, name := range rest {
		was := deny
		walk(name, nil, 0)
		deny = was
	}
	return deny, accepts
}

// IPTablesInputDeny reports whether "iptables -S" or "ip6tables -S" output
// drops unmatched input traffic.
func IPTablesInputDeny(out string) bool {
	deny, _ := iptInput(out)
	return deny
}

// parseIPTables reads the ACCEPT rules that filter incoming traffic.
func parseIPTables(out string) []FWRule {
	_, rules := parseIPTablesFull(out)
	return rules
}

// parseIPTablesFull reads "-A <chain> ... --dport(s) N -j ACCEPT" rules in
// INPUT and the chains it jumps to. FORWARD, OUTPUT and Docker's chains are
// not about this host's ports.
func parseIPTablesFull(out string) (bool, []FWRule) {
	deny, accepts := iptInput(out)
	var rules []FWRule
	for _, a := range accepts {
		chain := a.chain
		f := append([]string{"-A", chain}, a.match...)
		f = append(f, "-j", "ACCEPT")
		line := strings.Join(f, " ")
		var proto, ports, src, iface, ipset string
		loopback, negPort := false, false
		for i := 0; i+1 < len(f); i++ {
			neg := i > 0 && f[i-1] == "!" // iptables prints negation as "! -s X"
			switch f[i] {
			case "-p":
				proto = f[i+1]
			case "--dport", "--dports":
				ports, negPort = f[i+1], neg
			case "-s":
				if !neg { // "! -s X" admits everyone except X, so it stays anywhere
					src = f[i+1]
				}
			case "--src-range":
				if !neg { // -m iprange --src-range A-B
					src = "range " + f[i+1]
				}
			case "-i":
				if f[i+1] == "lo" && !neg {
					loopback = true
				}
				if !neg {
					iface = f[i+1]
				}
			case "--match-set":
				// "-m set --match-set NAME src" admits only the set's members.
				if !neg && i+2 < len(f) && strings.Contains(f[i+2], "src") {
					ipset = f[i+1]
				}
			}
		}
		if loopback || negPort {
			continue
		}
		if src == "0.0.0.0/0" || src == "::/0" {
			src = ""
		}
		if src == "" && ipset != "" {
			src = "ipset " + ipset // with or without a port, only the set's members are admitted
		}
		if ports == "" {
			// A port-less ACCEPT in INPUT or ufw-user-input admits every port,
			// unless it only matches return traffic or a non-port protocol.
			// ufw-before-input holds ufw's own boilerplate (ICMP, DHCP,
			// mDNS, established traffic), so it is not treated this way.
			if strings.HasPrefix(chain, "ufw-before-input") || !iptPortless(line, proto) {
				continue
			}
			ports = allPorts
			if src == "" && iface != "" {
				src = "interface " + iface
			}
		}
		switch strings.ToLower(proto) {
		case "all":
			proto = ""
		case "6":
			proto = "tcp"
		case "17":
			proto = "udp"
		}
		if src == "" {
			src = "anywhere"
		}
		for _, r := range portRanges(ports) {
			rules = append(rules, FWRule{Engine: "iptables", Proto: proto, From: r[0], To: r[1], Source: src, Raw: line})
		}
	}
	return deny, rules
}

// allPorts is the port list used for a rule that names no port.
const allPorts = "1:65535"

var nftNonPort = regexp.MustCompile(`\bct state\b|\bct status\b|\bicmp(v6)?\b|\bipv6-icmp\b|\bl4proto\b|\bip6? protocol\b|\bnexthdr\b|\bsport\b|\bigmp\b|\besp\b|\bah\b|\bsctp\b|\bgre\b`)

var nftCtState = regexp.MustCompile(`\bct state (\{[^}]*\}|\S+)`)

// nftPortless reports whether an nftables accept rule without a dport
// matches new connections to every port.
func nftPortless(rule string) bool {
	if m := nftCtState.FindStringSubmatch(rule); m != nil {
		return strings.Contains(m[1], "new") && !nftNonPort.MatchString(strings.Replace(rule, m[0], "", 1))
	}
	return !nftNonPort.MatchString(rule)
}

// iptPortless reports whether an iptables ACCEPT rule without --dport
// matches new TCP or UDP connections to every port.
func iptPortless(line, proto string) bool {
	switch strings.ToLower(proto) {
	case "", "all", "tcp", "udp", "6", "17":
	default:
		return false // icmp, esp, gre and other protocols have no ports
	}
	if strings.Contains(line, "--sport") || strings.Contains(line, "--icmp-type") {
		return false
	}
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "--state" || f[i] == "--ctstate" {
			if !strings.Contains(strings.ToUpper(f[i+1]), "NEW") {
				return false // only return traffic (ESTABLISHED, RELATED)
			}
		}
	}
	return true
}

// portRanges parses "22", "80,443", "8000:8100" and "8000-8100" lists.
// Named ufw application profiles ("Apache Full") are not ports and yield nothing.
func portRanges(s string) [][2]int {
	var out [][2]int
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		lo, hi, rng := strings.Cut(p, ":")
		if !rng {
			lo, hi, rng = strings.Cut(p, "-")
		}
		a, err := strconv.Atoi(lo)
		if err != nil || a < 1 || a > 65535 {
			continue
		}
		b := a
		if rng {
			if b, err = strconv.Atoi(hi); err != nil || b < a || b > 65535 {
				continue
			}
		}
		out = append(out, [2]int{a, b})
	}
	return out
}
