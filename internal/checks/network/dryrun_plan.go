package network

import "github.com/openvapt/openvapt/internal/sys"

// conditionalOps lists the operations in this package that run only when
// something read earlier allows them. A dry run reads nothing and never
// reaches them, so it prints this list instead. A test compares the list
// with the paths in the source and with what the checks do on the labs.
var conditionalOps = []sys.Planned{
	{Kind: "read", When: "a time service on UDP port 123 is reachable from the network", What: []string{
		"/etc/ntp.conf", "/etc/ntpsec/ntp.conf", "/etc/chrony/chrony.conf", "/etc/chrony.conf",
	}},
	{Kind: "stat", When: "an MCP client configuration file has the read bit for others; metadata only, of each parent folder of the file up to /", What: []string{
		"/", "/home", "/home/*", "/etc", "/etc/mcp",
	}},
	{Kind: "read", When: "a systemd unit starts Prometheus with $ARGS", What: []string{"/etc/default/prometheus"}},
	{Kind: "read", When: "the OpenSearch Dashboards configuration is found", What: []string{"/etc/opensearch/opensearch.yml"}},
	{Kind: "read", When: "an IPv6 listener is reachable from the network", What: []string{"/proc/net/ip6_tables_names"}},
	{Kind: "stat", When: "an IPv6 listener is reachable from the network and /proc/net/ip6_tables_names lists no table", What: []string{
		"/usr/sbin/ip6tables", "/usr/bin/ip6tables", "/sbin/ip6tables", "/bin/ip6tables",
	}},
	{Kind: "run", When: "an IPv6 listener is reachable from the network, and /proc/net/ip6_tables_names lists the filter table or ip6tables is the nf_tables variant and nf_tables is loaded", What: []string{"ip6tables -S"}},
	{Kind: "tls", When: "a mail service listens there for the network: the greeting, STARTTLS or STLS, then handshakes with TLS 1.2 to 1.3, TLS 1.0, TLS 1.1 and one weak TLS 1.2 suite at a time, each on a new connection; no login and no mail", What: []string{
		"STARTTLS 127.0.0.1:25", "STARTTLS 127.0.0.1:587", "STARTTLS 127.0.0.1:143", "STARTTLS 127.0.0.1:110",
	}},
}

// PlanConditional tells a dry run about conditionalOps.
func PlanConditional(s sys.System) { sys.PlanAll(s, conditionalOps) }
