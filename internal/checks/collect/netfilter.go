package collect

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// Listing firewall rules is not free of side effects. iptables -S and
// ip6tables -S (the legacy x_tables tools) ask the kernel for a table, and
// the kernel loads the iptable_filter or ip6table_filter module when it is
// not there yet. nft list ruleset sends an nfnetlink request, and the kernel
// answers a request for an unregistered subsystem by loading nf_tables
// (net/netfilter/nfnetlink.c, request_module("nfnetlink-subsys-%d")).
// Loading a kernel module changes kernel state, which a read-only tool must
// not do. So each listing command runs only when the kernel side it talks to
// is already loaded; otherwise there are no rules of that kind to read and
// the command is not started.

// ErrNotLoaded is returned instead of running a firewall listing command
// whose kernel module is not loaded.
var ErrNotLoaded = errors.New("not run: the kernel module this command reads is not loaded, and running it could load the module")

// Paths read to decide whether a listing command may run.
const (
	procIPTablesNames  = "/proc/net/ip_tables_names"
	procIP6TablesNames = "/proc/net/ip6_tables_names"
	sysNFTablesModule  = "/sys/module/nf_tables"
	procOSRelease      = "/proc/sys/kernel/osrelease"
)

// xtablesLoaded reports whether the filter table of the legacy iptables
// family behind a /proc/net/*_tables_names file is registered. iptables -S,
// ip6tables -S and ufw ask for the filter table, and the kernel loads its
// module on request when only another table (nat, mangle, raw) is there.
func xtablesLoaded(ctx context.Context, s sys.System, namesFile string) bool {
	r, err := s.ReadFile(ctx, namesFile)
	if err != nil {
		return false
	}
	for _, name := range strings.Fields(string(r.Data)) {
		if name == "filter" {
			return true
		}
	}
	return false
}

// NFTablesLoaded reports whether nf_tables is in the running kernel: loaded
// as a module (/sys/module/nf_tables exists) or built in (listed in the
// running kernel's modules.builtin file).
func NFTablesLoaded(ctx context.Context, s sys.System) bool {
	if _, err := s.Stat(sysNFTablesModule); err == nil {
		return true
	}
	rel, err := s.ReadFile(ctx, procOSRelease)
	if err != nil {
		return false
	}
	release := strings.TrimSpace(string(rel.Data))
	if release == "" || strings.ContainsAny(release, "/ \t\n") || strings.Contains(release, "..") {
		return false
	}
	b, err := s.ReadFile(ctx, "/lib/modules/"+release+"/modules.builtin")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b.Data), "\n") {
		if path.Base(strings.TrimSpace(line)) == "nf_tables.ko" {
			return true
		}
	}
	return false
}

// xtablesIsNFT reports whether the named iptables command is the nf_tables
// variant (iptables-nft), judged by the file its symbolic link resolves to
// (xtables-nft-multi). That variant reads nf_tables, not the legacy tables.
func xtablesIsNFT(s sys.System, name string) bool {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		fi, err := s.Stat(dir + "/" + name)
		if err != nil {
			continue
		}
		eff, ok := fi.Effective()
		return ok && strings.Contains(path.Base(eff.Path), "nft")
	}
	return false
}

func runXtables(ctx context.Context, s sys.System, name, namesFile string) (string, error) {
	sys.Plan(s, "run", name+" -S", namesFile+" lists the filter table, or "+name+" is the nf_tables variant and nf_tables is loaded")
	loaded := xtablesLoaded(ctx, s, namesFile)
	if !loaded && xtablesIsNFT(s, name) {
		loaded = NFTablesLoaded(ctx, s)
	}
	if !loaded {
		return "", ErrNotLoaded
	}
	return s.Run(ctx, name, "-S")
}

// IPTablesList runs "iptables -S" only when the IPv4 tables it reads are
// already loaded, and returns ErrNotLoaded otherwise.
func IPTablesList(ctx context.Context, s sys.System) (string, error) {
	return runXtables(ctx, s, "iptables", procIPTablesNames)
}

// IP6TablesList is IPTablesList for "ip6tables -S".
func IP6TablesList(ctx context.Context, s sys.System) (string, error) {
	return runXtables(ctx, s, "ip6tables", procIP6TablesNames)
}

// NFTRuleset runs "nft list ruleset" only when nf_tables is already in the
// kernel, and returns ErrNotLoaded otherwise.
func NFTRuleset(ctx context.Context, s sys.System) (string, error) {
	sys.Plan(s, "run", "nft list ruleset", sysNFTablesModule+" exists or nf_tables is built into the running kernel")
	if !NFTablesLoaded(ctx, s) {
		return "", ErrNotLoaded
	}
	return s.Run(ctx, "nft", "list", "ruleset")
}

// UFWStatus runs "ufw status verbose" only when the IPv4 tables are already
// loaded. ufw answers a status request by running iptables -L itself, even
// when it is inactive, so it is held to the same rule; an active ufw always
// has its chains, and so its tables, loaded.
func UFWStatus(ctx context.Context, s sys.System) (string, error) {
	sys.Plan(s, "run", "ufw status verbose", procIPTablesNames+" lists the filter table, or iptables is the nf_tables variant and nf_tables is loaded")
	loaded := xtablesLoaded(ctx, s, procIPTablesNames)
	if !loaded && xtablesIsNFT(s, "iptables") {
		loaded = NFTablesLoaded(ctx, s)
	}
	if !loaded {
		return "", ErrNotLoaded
	}
	return s.Run(ctx, "ufw", "status", "verbose")
}

// MarkNetfilterLoaded is for fixtures and tests: it gives a Fake the kernel
// state (loaded tables and modules) that matches the firewall listing
// commands it answers, so a fixture that defines "iptables -S" describes a
// machine where iptables is in use.
func MarkNetfilterLoaded(f *sys.Fake) {
	if f.Files == nil {
		f.Files = map[string]string{}
	}
	set := func(p, v string) {
		if _, ok := f.Files[p]; !ok {
			f.Files[p] = v
		}
	}
	for cmd := range f.Commands {
		switch {
		case cmd == "iptables -S" || strings.HasPrefix(cmd, "ufw status"):
			set(procIPTablesNames, "filter\n")
		case cmd == "ip6tables -S":
			set(procIP6TablesNames, "filter\n")
		case cmd == "nft list ruleset":
			set(sysNFTablesModule, "")
		}
	}
}
