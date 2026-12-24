package network

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// NET-MON-001: monitoring consoles (Prometheus, Grafana, Kibana, OpenSearch
// Dashboards) whose administrative or anonymous access is open to the
// network, read from service units and configuration files. Detection only:
// no HTTP request is sent to any console.

var promFlag = regexp.MustCompile(`--web\.(enable-admin-api|enable-lifecycle)\b`)
var promListen = regexp.MustCompile(`--web\.listen-address[= ]+"?([^\s"]+)`)
var promWebConfig = regexp.MustCompile(`--web\.config\.file[= ]+"?([^\s"]+)`)

// prometheusResults judges every unit that starts Prometheus. Debian's unit
// takes its options from ARGS in /etc/default/prometheus.
func prometheusResults(ctx context.Context, s sys.System) []check.Result {
	var res []check.Result
	for _, u := range collect.Units(ctx, s) {
		if filepath.Base(u.Program()) != "prometheus" {
			continue
		}
		cmd := u.Get("service.execstart")
		complete := u.Complete
		if strings.Contains(cmd, "$ARGS") {
			if r, err := s.ReadFile(ctx, "/etc/default/prometheus"); err == nil {
				if v := collect.ParseKV(string(r.Data))["args"]; len(v) > 0 {
					cmd += " " + v[len(v)-1]
				}
				complete = complete && r.Complete
			}
		}
		flags := promFlag.FindAllString(cmd, -1)
		listen := "0.0.0.0:9090 (the default)"
		wide := true
		if m := promListen.FindStringSubmatch(cmd); m != nil {
			listen, wide = m[1], !loopbackHost(hostOf(m[1]))
		}
		protected := false
		if m := promWebConfig.FindStringSubmatch(cmd); m != nil {
			if r, err := s.ReadFile(ctx, m[1]); err == nil {
				t := string(r.Data)
				protected = strings.Contains(t, "basic_auth_users") || strings.Contains(t, "RequireAndVerifyClientCert")
			}
		}
		switch {
		case len(flags) > 0 && wide && !protected:
			res = append(res, check.FailR(u.Path, "Prometheus enables administrative HTTP endpoints on a network-reachable listener", strings.Join(flags, " "), "listen address "+listen))
		case !complete:
			res = append(res, check.IncompleteR(u.Path, "The unit file was truncated or unreadable"))
		case len(flags) > 0 && protected:
			res = append(res, check.PassR(u.Path, "Administrative endpoints are enabled behind the web configuration file's authentication"))
		case len(flags) > 0:
			res = append(res, check.PassR(u.Path, "Administrative endpoints are enabled on loopback only", "listen address "+listen))
		default:
			res = append(res, check.PassR(u.Path, "The admin and lifecycle endpoints are not enabled"))
		}
	}
	return res
}

// grafanaEvaluate reads grafana.ini. The stock file keeps every setting as
// a ; comment, which the ini reader ignores.
func grafanaEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		for _, sec := range parseINI(f.Text) {
			switch sec.Name {
			case "auth.anonymous":
				if v, ok := sec.get("enabled"); ok && truthy(v) {
					role, _ := sec.get("org_role")
					if role == "" {
						role = "Viewer"
					}
					bad = append(bad, f.Path+": [auth.anonymous] enabled = true (role "+role+"): dashboards are open without a login")
				}
			case "security":
				// Only the publicly known default is ever named.
				if v, ok := sec.get("admin_password"); ok && v == "admin" {
					bad = append(bad, f.Path+": [security] admin_password is set to the default value")
				}
			}
		}
	}
	return bad, notes
}

// yamlFlat reads the "key: value" settings of a YAML file into dotted keys,
// so the nested form (server: then an indented host: 0.0.0.0) reads the same
// as the flat form (server.host: 0.0.0.0). Lists are not needed here and
// are skipped.
func yamlFlat(text string) map[string]string {
	m := map[string]string{}
	type level struct {
		indent int
		key    string
	}
	var stack []level
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if i := strings.Index(raw, "#"); i == 0 || (i > 0 && (raw[i-1] == ' ' || raw[i-1] == '\t')) {
			raw = raw[:i]
		}
		line := strings.TrimSpace(raw)
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, "-") {
			continue
		}
		indent := indentOf(raw)
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		key := strings.Trim(strings.TrimSpace(k), `"'`)
		if len(stack) > 0 {
			key = stack[len(stack)-1].key + "." + key
		}
		if v = strings.TrimSpace(v); v == "" {
			stack = append(stack, level{indent, key})
			continue
		}
		m[key] = strings.Trim(v, `"'`)
	}
	return m
}

// dashboardEvaluate judges Kibana or OpenSearch Dashboards: bound beyond
// loopback while the security features of the console, or of the search
// engine on the same machine, are turned off.
func dashboardEvaluate(ctx context.Context, s sys.System, f confText, engineFile, engineKey, engineOff, ownKey string) (bad, notes []string) {
	m := yamlFlat(f.Text)
	host, set := m["server.host"]
	if !set || loopbackHost(host) {
		return nil, []string{"server.host is loopback (the default is localhost)"}
	}
	var why []string
	if v, ok := m[ownKey]; ok && strings.EqualFold(v, engineOff) {
		why = append(why, f.Path+": "+ownKey+": "+v)
	}
	if r, err := s.ReadFile(ctx, engineFile); err == nil {
		if v, ok := yamlFlat(string(r.Data))[engineKey]; ok && strings.EqualFold(v, engineOff) {
			why = append(why, engineFile+": "+engineKey+": "+v)
		}
	}
	if len(why) == 0 {
		return nil, []string{"server.host is " + host + " and no setting turns security off"}
	}
	return append([]string{f.Path + ": server.host: " + host}, why...), nil
}

func monitoringRun(ctx context.Context, s sys.System) []check.Result {
	res := prometheusResults(ctx, s)
	one := func(path, name string, eval func(confText) (bad, notes []string)) {
		files, complete := readTexts(ctx, s, path)
		for _, f := range files {
			bad, notes := eval(f)
			switch {
			case len(bad) > 0:
				res = append(res, check.FailR(f.Path, name+" is open to the network without a login", bad...))
			case !complete:
				res = append(res, check.IncompleteR(f.Path, "Configuration input was truncated"))
			default:
				res = append(res, check.PassR(f.Path, name+" keeps its login in force for network clients", notes...))
			}
		}
	}
	one("/etc/grafana/grafana.ini", "Grafana", func(f confText) (bad, notes []string) { return grafanaEvaluate([]confText{f}) })
	one("/etc/kibana/kibana.yml", "Kibana", func(f confText) (bad, notes []string) {
		return dashboardEvaluate(ctx, s, f, "/etc/elasticsearch/elasticsearch.yml", "xpack.security.enabled", "false", "xpack.security.enabled")
	})
	one("/etc/opensearch-dashboards/opensearch_dashboards.yml", "OpenSearch Dashboards", func(f confText) (bad, notes []string) {
		return dashboardEvaluate(ctx, s, f, "/etc/opensearch/opensearch.yml", "plugins.security.disabled", "true", "opensearch_security.enabled")
	})
	if len(res) == 0 {
		return []check.Result{check.SkipR("monitoring consoles", "No Prometheus unit and no Grafana, Kibana or OpenSearch Dashboards configuration was found")}
	}
	return res
}

func init() {
	check.Register(&check.Check{
		ID:        "NET-MON-001",
		Title:     "Monitoring Console Open Without Authentication",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatIdentity,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
		Summary:   "Prometheus exposes its admin or lifecycle API to the network, Grafana allows anonymous access or keeps the default admin password, or Kibana or OpenSearch Dashboards is bound beyond loopback with security off.",
		Rationale: "Monitoring consoles hold a map of the whole environment: host names, versions, queries and often credentials inside dashboards and data sources. Prometheus has no login of its own, so its admin API (delete series, snapshots) and lifecycle API (reload, shut down) work for anyone who reaches the port. Anonymous Grafana and a search console with security off give the same view to every visitor.",
		Detection: "Reads service units that start Prometheus (with ARGS from /etc/default/prometheus) for --web.enable-admin-api or --web.enable-lifecycle on a non-loopback --web.listen-address, unless a web configuration file sets basic authentication or client certificates. Reads grafana.ini for [auth.anonymous] enabled = true and for admin_password left at its default value. Reads kibana.yml and opensearch_dashboards.yml (flat keys such as server.host, or the same keys nested) for a non-loopback server.host together with a setting that turns security off there or in the search engine's configuration on the same machine. One result is given per console found. No HTTP request is sent.",
		Fix:       "Prometheus: remove the two flags, or bind with --web.listen-address=127.0.0.1:9090 and publish through a reverse proxy with authentication. Grafana: set enabled = false under [auth.anonymous] and change the admin password (grafana-cli admin reset-admin-password). Kibana and OpenSearch Dashboards: keep security enabled in the search engine and the console, or set server.host to localhost.",
		Verify:    "From another machine, a request to the console without credentials is refused or shows a login page, and the Prometheus admin endpoints answer that the admin API is not enabled.",
		Refs: []check.Ref{
			{Title: "Prometheus, Security model", URL: "https://prometheus.io/docs/operating/security/"},
			{Title: "Grafana Documentation, Anonymous Authentication", URL: "https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/anonymous-auth/"},
			{Title: "Kibana Configuration Reference, Security Settings", URL: "https://www.elastic.co/docs/reference/kibana/configuration-reference/security-settings"},
			{Title: "OpenSearch Documentation, Disabling and Enabling the Security Plugin", URL: "https://docs.opensearch.org/latest/security/configuration/disable-enable-security/"},
		},
		Standards: check.Standards{CWE: []string{"CWE-306", "CWE-1392"}, OWASP: []string{"A07:2025", "A02:2025"}, NIST: []string{"IA-2", "AC-3", "SC-7", "AC-17"}, CISTopic: "Require authentication for administrative and code execution interfaces"},
		Run:       withUnitsGap(check.Careful(monitoringRun)),
	})
}

// withUnitsGap wraps a check that judges services from their systemd units.
// When the unit view is partial (collect.UnitsGap, the same rule the host
// and web checks use: a unit file or drop-in was truncated or unreadable, or
// the machine has more units than one scan reads), a service may not have
// been seen: a Skip is replaced, and one Incomplete result is added beside
// the per-target results. A Fail stands, and a Pass for a named target stays
// true for it.
func withUnitsGap(run func(context.Context, sys.System) []check.Result) func(context.Context, sys.System) []check.Result {
	return func(ctx context.Context, s sys.System) []check.Result {
		rs := run(ctx, s)
		gap := collect.UnitsGap(ctx, s, false)
		if len(gap) == 0 {
			return rs
		}
		out := rs[:0:0]
		for _, r := range rs {
			if r.Status != check.Skip {
				out = append(out, r)
			}
		}
		return append(out, check.IncompleteR("systemd units", "Not every service unit could be read, so a service one of them starts could not be judged", gap...))
	}
}
