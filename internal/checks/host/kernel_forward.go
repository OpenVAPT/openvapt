package host

import (
	"context"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// containerMarkers are read-only signs that a container runtime or a
// Kubernetes node runs on this machine. Such hosts need IP forwarding so
// container traffic can leave the bridge network.
var containerMarkers = []string{
	"/var/run/docker.sock", "/run/docker.sock",
	"/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock",
	"/run/crio/crio.sock", "/var/run/crio/crio.sock",
	"/etc/kubernetes",
	"/sys/class/net/docker0", "/sys/class/net/cni0", "/sys/class/net/cbr0",
	"/sys/class/net/flannel.1", "/sys/class/net/cilium_host", "/sys/class/net/podman0",
}

// containerRuntime returns the first container runtime marker present, or "".
func containerRuntime(s sys.System) string {
	for _, p := range containerMarkers {
		if _, err := s.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

var nftForwardPolicy = regexp.MustCompile(`hook\s+forward[^;]*;[^}]*?policy\s+(accept|drop)`)

// nftFirewalldForwardRejects reports whether the ruleset holds firewalld's
// base forward chain (filter_FORWARD) and that chain ends in an
// unconditional reject, which is how firewalld denies forwarded traffic
// while keeping an accept policy.
func nftFirewalldForwardRejects(ruleset string) bool {
	depth, in := 0, false
	last := ""
	for _, raw := range strings.Split(ruleset, "\n") {
		line := strings.TrimSpace(raw)
		if !in {
			if strings.HasPrefix(line, "chain filter_FORWARD ") && strings.HasSuffix(line, "{") {
				in, depth, last = true, 1, ""
			}
			continue
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth <= 0 {
			return last == "reject" || strings.HasPrefix(last, "reject with ")
		}
		if line != "" {
			last = line
		}
	}
	return false
}

// forwardFiltered reads the FORWARD policy read-only. It returns
// (filtered, known, evidence): filtered is true when the forward path drops
// by default or Docker's DOCKER-USER chain filters it.
func forwardFiltered(ctx context.Context, s sys.System) (bool, bool, string) {
	iptEv, iptKnown := "", false
	if out, err := collect.IPTablesList(ctx, s); err == nil && strings.Contains(out, "-P FORWARD") {
		lastDockerUser := ""
		policy := ""
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "-P FORWARD ") {
				policy = strings.TrimSpace(strings.TrimPrefix(line, "-P FORWARD "))
			}
			// Docker appends "-A DOCKER-USER -j RETURN" as the chain's final
			// rule and admins insert their deny before it, so a trailing
			// unconditional RETURN is skipped when judging the chain.
			if strings.HasPrefix(line, "-A DOCKER-USER ") && line != "-A DOCKER-USER -j RETURN" {
				lastDockerUser = line
			}
		}
		if policy == "DROP" || policy == "REJECT" {
			return true, true, "iptables FORWARD policy " + policy
		}
		// DOCKER-USER filters the forward path only when it ends in an
		// unconditional deny; a DROP that matches one source still lets all
		// other forwarded traffic through.
		if dockerUserDefaultDeny(lastDockerUser) {
			return true, true, "iptables DOCKER-USER chain drops or rejects forwarded traffic"
		}
		iptEv, iptKnown = "iptables FORWARD policy "+policy, true
	}
	// An ACCEPT policy in the iptables view is not the last word: with
	// iptables-nft, firewalld (and any native nftables ruleset) filters the
	// forward hook in its own tables, which iptables -S does not show. A
	// packet must pass every chain on the hook, so one forward chain with a
	// drop policy means forwarded traffic is filtered by default.
	if out, err := collect.NFTRuleset(ctx, s); err == nil && strings.Contains(out, "hook forward") {
		policies := nftForwardPolicy.FindAllStringSubmatch(out, -1)
		for _, m := range policies {
			if m[1] == "drop" {
				return true, true, "nftables forward chain policy drop"
			}
		}
		// firewalld's forward chain keeps an accept policy and ends in a
		// reject rule instead.
		if nftFirewalldForwardRejects(out) {
			return true, true, "nftables firewalld forward chain ends in a reject rule"
		}
		if len(policies) > 0 && !iptKnown {
			return false, true, "nftables forward chain policy accept"
		}
	}
	if iptKnown {
		return false, true, iptEv
	}
	return false, false, ""
}

// dockerUserDefaultDeny reports whether the last DOCKER-USER rule denies
// everything, or everything arriving on one interface (the documented way to
// block outside access to containers): "-j DROP" or "-j REJECT" with at most
// an "-i <iface>" match (REJECT may carry --reject-with). A rule matching a
// source, destination, protocol or module is too narrow to count.
func dockerUserDefaultDeny(rule string) bool {
	f := strings.Fields(rule)
	if len(f) >= 4 && f[0] == "-A" && f[1] == "DOCKER-USER" && f[2] == "-i" && !strings.HasPrefix(f[3], "!") {
		f = append([]string{"-A", "DOCKER-USER"}, f[4:]...)
	}
	if len(f) < 4 || f[0] != "-A" || f[1] != "DOCKER-USER" || f[2] != "-j" {
		return false
	}
	switch {
	case f[3] == "DROP" && len(f) == 4:
		return true
	case f[3] == "REJECT" && (len(f) == 4 || (len(f) == 6 && f[4] == "--reject-with")):
		return true
	}
	return false
}

// runIPForward evaluates HOST-KRN-005 with container context: a container or
// Kubernetes host needs forwarding, so it passes with context when the
// forward path is filtered, fails when forwarded traffic is accepted by
// default, and is incomplete when the policy cannot be read.
func runIPForward(ctx context.Context, s sys.System, key, v string) check.Result {
	rt := containerRuntime(s)
	if rt == "" {
		return check.FailR(key, key+" = "+v+" (hardened value: 0)")
	}
	ctxNote := "container runtime detected (" + rt + "); forwarding is required by the runtime"
	filtered, known, ev := forwardFiltered(ctx, s)
	switch {
	case !known:
		return check.IncompleteR(key, key+" = "+v+"; "+ctxNote+", but the FORWARD policy could not be read. Confirm forwarded traffic is filtered (FORWARD policy DROP or DOCKER-USER rules; see NET-FW-005)", ctxNote)
	case filtered:
		return check.PassR(key, key+" = "+v+" is expected on this container host and the forward path is filtered (see NET-FW-005 for published ports)", ctxNote, ev)
	}
	return check.FailR(key, key+" = "+v+"; "+ctxNote+", but forwarded traffic is accepted by default. Set the FORWARD policy to DROP or add DOCKER-USER rules (see NET-FW-005)", ctxNote, ev)
}
