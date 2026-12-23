package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

// ranFake records which commands were really started.
type ranFake struct {
	*sys.Fake
	ran []string
}

func (r *ranFake) Run(ctx context.Context, name string, args ...string) (string, error) {
	r.ran = append(r.ran, strings.Join(append([]string{name}, args...), " "))
	return r.Fake.Run(ctx, name, args...)
}

// Listing firewall rules can load kernel modules, so no listing command may
// start unless the kernel side it reads is already loaded.
func TestFirewallListingNeverRunsForUnloadedTables(t *testing.T) {
	ctx := context.Background()
	cmds := map[string]string{
		"iptables -S":        "-P INPUT DROP\n",
		"ip6tables -S":       "-P INPUT DROP\n",
		"nft list ruleset":   "table inet f {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
		"ufw status verbose": "Status: active\nDefault: deny (incoming)\n",
	}
	f := &ranFake{Fake: &sys.Fake{Commands: cmds, Files: map[string]string{}, Infos: map[string]sys.FileInfo{}}}
	for name, fn := range map[string]func(context.Context, sys.System) (string, error){"iptables": IPTablesList, "ip6tables": IP6TablesList, "nft": NFTRuleset, "ufw": UFWStatus} {
		if _, err := fn(ctx, f); !errors.Is(err, ErrNotLoaded) {
			t.Errorf("%s ran with nothing loaded: %v", name, err)
		}
	}
	if fw := ReadFirewall(ctx, f); fw.Engine != "" {
		t.Errorf("a firewall was read with no tables loaded: %+v", fw)
	}
	if len(f.ran) != 0 {
		t.Fatalf("commands started with nothing loaded: %v", f.ran)
	}

	// An empty names file means the module is absent or holds no table.
	f.Files[procIPTablesNames] = "\n"
	if _, err := IPTablesList(ctx, f); !errors.Is(err, ErrNotLoaded) {
		t.Errorf("iptables ran on an empty names file: %v", err)
	}
	// iptables -S asks for the filter table; another table being loaded
	// does not make that request free of side effects.
	f.Files[procIPTablesNames] = "nat\nmangle\nraw\n"
	f.Files[procIP6TablesNames] = "nat\n"
	for name, fn := range map[string]func(context.Context, sys.System) (string, error){"iptables": IPTablesList, "ip6tables": IP6TablesList, "ufw": UFWStatus} {
		if _, err := fn(ctx, f); !errors.Is(err, ErrNotLoaded) {
			t.Errorf("%s ran with only the nat, mangle or raw tables loaded: %v", name, err)
		}
	}
	if len(f.ran) != 0 {
		t.Fatalf("commands started without the filter table: %v", f.ran)
	}
	f.Files[procIPTablesNames] = "\n"
	// Each family is gated by its own file.
	f.Files[procIP6TablesNames] = "filter\n"
	if _, err := IP6TablesList(ctx, f); err != nil {
		t.Errorf("ip6tables with loaded tables: %v", err)
	}
	if _, err := IPTablesList(ctx, f); !errors.Is(err, ErrNotLoaded) {
		t.Errorf("IPv6 tables must not unlock iptables: %v", err)
	}
	if got := strings.Join(f.ran, ","); got != "ip6tables -S" {
		t.Errorf("ran %q", got)
	}

	// iptables-nft reads nf_tables: it runs when nf_tables is loaded, and
	// the legacy binary does not.
	f.Infos["/usr/sbin/iptables"] = sys.FileInfo{Path: "/usr/sbin/iptables", Mode: fs.ModeSymlink | 0o777, Target: &sys.FileInfo{Path: "/usr/sbin/xtables-legacy-multi", Mode: 0o755}}
	f.Files[sysNFTablesModule] = ""
	if _, err := IPTablesList(ctx, f); !errors.Is(err, ErrNotLoaded) {
		t.Errorf("legacy iptables ran because nf_tables is loaded: %v", err)
	}
	f.Infos["/usr/sbin/iptables"] = sys.FileInfo{Path: "/usr/sbin/iptables", Mode: fs.ModeSymlink | 0o777, Target: &sys.FileInfo{Path: "/usr/sbin/xtables-nft-multi", Mode: 0o755}}
	if _, err := IPTablesList(ctx, f); err != nil {
		t.Errorf("iptables-nft with nf_tables loaded: %v", err)
	}
	if _, err := NFTRuleset(ctx, f); err != nil {
		t.Errorf("nft with nf_tables loaded: %v", err)
	}
}

func TestNFTablesBuiltIn(t *testing.T) {
	ctx := context.Background()
	f := &sys.Fake{Files: map[string]string{
		procOSRelease: "6.8.0-45-generic\n",
		"/lib/modules/6.8.0-45-generic/modules.builtin": "kernel/net/netfilter/nfnetlink.ko\nkernel/net/netfilter/nf_tables.ko\n",
	}}
	if !NFTablesLoaded(ctx, f) {
		t.Error("built-in nf_tables not recognised")
	}
	f.Files["/lib/modules/6.8.0-45-generic/modules.builtin"] = "kernel/net/netfilter/nf_tables_x.ko\n"
	if NFTablesLoaded(ctx, f) {
		t.Error("a different module name was accepted")
	}
	// A release string that could leave /lib/modules is refused.
	g := &sys.Fake{Files: map[string]string{procOSRelease: "../../etc\n", "/lib/modules/../../etc/modules.builtin": "nf_tables.ko\n"}}
	if NFTablesLoaded(ctx, g) {
		t.Error("path traversal in the kernel release was followed")
	}
}

// The dry run still lists the listing commands, with their condition.
func TestDryRunListsConditionalFirewallCommands(t *testing.T) {
	var b bytes.Buffer
	rec := &sys.Recorder{W: &b}
	ReadFirewall(context.Background(), rec)
	_, _ = IP6TablesList(context.Background(), rec)
	out := b.String()
	for _, want := range []string{"run    iptables -S (only when", "run    ip6tables -S (only when", "run    nft list ruleset (only when", "run    ufw status verbose (only when", "read   /proc/net/ip_tables_names", "read   /proc/net/ip6_tables_names", "stat   /sys/module/nf_tables"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run lacks %q in:\n%s", want, out)
		}
	}
}

// M16: a site's port comes from its own listen or <VirtualHost> line.
func TestWebTargetsCarryTheConfiguredPort(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{
		"/etc/nginx/conf.d/a.conf": "server {\n listen 8080;\n listen [::]:8080;\n server_name plain.example.test;\n}\n" +
			"server {\n listen 127.0.0.1:8443 ssl http2;\n server_name tls.example.test;\n}\n" +
			"server {\n listen 80;\n listen 443 ssl;\n server_name both.example.test;\n}\n" +
			"server {\n listen unix:/run/x.sock;\n server_name sock.example.test;\n}\n" +
			"server {\n listen 99999;\n server_name badport.example.test;\n}\n" +
			"server {\n listen 9443;\n ssl_certificate /etc/ssl/a.pem;\n server_name cert.example.test;\n}\n",
		"/etc/apache2/sites-enabled/b.conf": "<VirtualHost *:8081>\n ServerName apache.example.test\n</VirtualHost>\n" +
			"<VirtualHost 10.0.0.1:8444>\n ServerName apachetls.example.test\n SSLEngine on\n</VirtualHost>\n" +
			"<VirtualHost *:443>\n ServerName std.example.test\n</VirtualHost>\n" +
			"<VirtualHost *>\n ServerName noport.example.test\n</VirtualHost>\n",
	}}
	want := map[string]string{
		"plain.example.test": "http:8080", "tls.example.test": "https:8443", "both.example.test": "http:80 https:443",
		"sock.example.test": "http:80", "badport.example.test": "http:80", "cert.example.test": "http:9443", // nginx serves TLS only where a listen line says ssl

		"apache.example.test": "http:8081", "apachetls.example.test": "https:8444", "std.example.test": "https:443", "noport.example.test": "http:80",
	}
	got := WebTargets(f)
	have := map[string]string{}
	for _, g := range got {
		have[g.Name] = strings.TrimSpace(have[g.Name] + " " + g.Scheme + ":" + g.Port)
		if !sys.ValidPort(g.Port) {
			t.Errorf("%s: invalid port %q", g.Name, g.Port)
		}
	}
	if !maps.Equal(have, want) {
		t.Errorf("got %v, want %v", have, want)
	}
	for arg, p := range map[string]string{"8080": "8080", "*:443": "443", "[::]:8443": "8443", "[::1]": "", "0": "", "65536": "", "unix:/a:1": "", "$port": "", "127.0.0.1": ""} {
		if got := listenPort(arg); got != p {
			t.Errorf("listenPort(%q) = %q, want %q", arg, got, p)
		}
	}
}

func TestVersionsNotUnderstoodAndApproximateMatcher(t *testing.T) {
	items := []Installed{
		{Ecosystem: "Alpine:v3.20", Package: "gcc", Version: "10.2.0_Git1-r0"},
		{Ecosystem: "Alpine:v3.20", Package: "musl", Version: "1.2.5-r0"},
		{Ecosystem: "PyPI", Package: "flask", Version: "not a version"},
		{Ecosystem: "PyPI", Package: "flask", Version: "not a version"},
		{Ecosystem: "Debian:12", Package: "bash", Version: "anything"},
		{Ecosystem: "Alpine:v3.20", Package: "zlib", Version: "x_y", Layer: "abc"},
	}
	got := VersionsNotUnderstood(items)
	want := []string{"gcc 10.2.0_Git1-r0 (Alpine:v3.20)", "flask not a version (PyPI)", "zlib x_y (Alpine:v3.20) in layer abc"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %v, want %v", got, want)
	}
	msg, ev := ApproximateNote(got)
	if !strings.Contains(msg, "3 installed version(s)") || len(ev) != 3 {
		t.Errorf("note: %q %v", msg, ev)
	}
	const approx = "range, approximate (version format not recognised)"
	if m := (Installed{}).Matcher(approx); m != approx {
		t.Errorf("plain item: %q", m)
	}
	if m := (Installed{Layer: "abc"}).Matcher(approx); !strings.Contains(m, "heuristic") || !strings.Contains(m, "approximate") {
		t.Errorf("layer item lost the approximate label: %q", m)
	}
	if m := (Installed{Heuristic: true}).Matcher("range"); strings.Contains(m, "approximate") {
		t.Errorf("exact comparison labelled approximate: %q", m)
	}
}

func TestUnitsGap(t *testing.T) {
	ctx := context.Background()
	f := &sys.Fake{Files: map[string]string{
		"/etc/systemd/system/app.service":     "[Service]\nExecStart=/opt/app\n",
		"/usr/lib/systemd/system/pkg.service": "[Service]\nExecStart=/usr/bin/pkg\n",
	}}
	if g := UnitsGap(ctx, f, false); g != nil {
		t.Errorf("whole unit set reported a gap: %v", g)
	}
	g := &sys.Fake{Files: f.Files, IncompleteFiles: map[string]bool{"/usr/lib/systemd/system/pkg.service": true}}
	if gap := UnitsGap(ctx, g, false); len(gap) != 1 || !strings.Contains(gap[0], "pkg.service") {
		t.Errorf("truncated packaged unit: %v", gap)
	}
	if gap := UnitsGap(ctx, g, true); gap != nil {
		t.Errorf("a packaged unit must not affect custom-only checks: %v", gap)
	}
	many := &sys.Fake{Files: map[string]string{}}
	for i := 0; i < maxUnits+3; i++ {
		many.Files[fmt.Sprintf("/usr/lib/systemd/system/u%04d.service", i)] = "[Service]\nExecStart=/usr/bin/x\n"
	}
	if gap := UnitsGap(ctx, many, false); len(gap) != 1 || !strings.Contains(gap[0], "3 service unit(s) beyond the limit") {
		t.Errorf("unread units: %v", gap)
	}
	if gap := UnitsGap(ctx, many, true); gap != nil {
		t.Errorf("unread packaged units must not affect custom-only checks: %v", gap)
	}
}
