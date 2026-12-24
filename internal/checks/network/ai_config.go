package network

import (
	"context"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// NET-AI-003 and NET-AI-004: how self-hosted AI services and Model Context
// Protocol (MCP) servers are configured, read from systemd units, Docker
// Compose files and the tools' own configuration files. Detection only: no
// request, prompt or model call is sent, and no token value is ever copied.

// serviceDef is one long-running service as its unit or Compose file
// describes it.
type serviceDef struct {
	Where    string            // file, and the Compose service name
	Cmd      string            // the command line
	Env      map[string]string // environment variables set for it
	Compose  bool              // defined in a Compose file (runs in a container)
	Ports    []string          // Compose only: published ports that are not loopback
	Complete bool
}

var composeNames = []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}

var composeEnvLine = regexp.MustCompile(`^-?\s*"?([A-Za-z_][A-Za-z0-9_]*)"?\s*[=:]\s*(.*)$`)
var composePort = regexp.MustCompile(`^-\s*"?((?:\d{1,3}\.){3}\d{1,3}:|\[[0-9a-fA-F:]+\]:)?(\d+)(?:-\d+)?:(\d+)`)

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

// composeServices splits a Compose file into its services with a small
// indentation reader: enough to find each service's command, environment
// and published ports, without a YAML library.
func composeServices(path, text string, complete bool) []serviceDef {
	var out []serviceDef
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	in, svcIndent := false, -1
	var cur *serviceDef
	section := ""
	sectionIndent := 0
	for _, raw := range lines {
		if i := strings.Index(raw, " #"); i >= 0 {
			raw = raw[:i]
		}
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		ind := indentOf(raw)
		if ind == 0 {
			in = t == "services:"
			svcIndent, cur = -1, nil
			continue
		}
		if !in {
			continue
		}
		if svcIndent < 0 {
			svcIndent = ind
		}
		if ind == svcIndent && strings.HasSuffix(t, ":") {
			out = append(out, serviceDef{Where: path + " service " + strings.TrimSuffix(t, ":"), Env: map[string]string{}, Compose: true, Complete: complete})
			cur = &out[len(out)-1]
			section = ""
			continue
		}
		if cur == nil {
			continue
		}
		if section != "" && ind <= sectionIndent {
			section = ""
		}
		if section == "" {
			k, v, _ := strings.Cut(t, ":")
			v = strings.TrimSpace(v)
			switch k {
			case "command", "entrypoint", "image":
				cur.Cmd += " " + strings.Trim(v, `[]"'`)
				if v == "" {
					section, sectionIndent = "command", ind
				}
			case "environment":
				section, sectionIndent = "environment", ind
			case "ports":
				section, sectionIndent = "ports", ind
			}
			continue
		}
		switch section {
		case "command":
			cur.Cmd += " " + strings.Trim(strings.TrimPrefix(t, "- "), `"'`)
		case "environment":
			if m := composeEnvLine.FindStringSubmatch(t); m != nil {
				cur.Env[m[1]] = strings.Trim(strings.TrimSpace(m[2]), `"'`)
			}
		case "ports":
			if m := composePort.FindStringSubmatch(t); m != nil && !loopbackHost(strings.TrimSuffix(m[1], ":")) {
				cur.Ports = append(cur.Ports, strings.Trim(strings.TrimPrefix(t, "- "), `"'`))
			}
		}
	}
	for i := range out {
		out[i].Cmd = strings.Join(strings.Fields(strings.ReplaceAll(out[i].Cmd, `",`, " ")), " ")
	}
	return out
}

// serviceDefs returns every long-running systemd service and every Compose
// service found in the usual application folders.
func serviceDefs(ctx context.Context, s sys.System) ([]serviceDef, []check.Result) {
	var out []serviceDef
	var more []check.Result
	for _, u := range collect.Units(ctx, s) {
		if !u.LongRunning() {
			continue
		}
		out = append(out, serviceDef{Where: u.Path, Cmd: u.Get("service.execstart"), Env: u.Env(), Complete: u.Complete})
	}
	paths, gap := collect.ProjectFiles(ctx, s, composeNames...)
	for _, p := range paths {
		r, err := sys.ReadFileNoFollow(ctx, s, p)
		if err != nil {
			if !collect.Absent(s, p) {
				more = append(more, check.IncompleteR(p, "The Compose file could not be read, or is a symbolic link, which is not followed"))
			}
			continue
		}
		out = append(out, composeServices(p, string(r.Data), r.Complete)...)
	}
	if gap != "" {
		more = append(more, check.IncompleteR("compose files", gap))
	}
	return out, more
}

// envFold looks a variable up without regard to letter case.
func envFold(env map[string]string, name string) (string, bool) {
	for k, v := range env {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

var argHost = regexp.MustCompile(`--(?:host|bind|listen|address|server-name|server_name)[= ]+"?([^\s"]+)`)
var modelServer = regexp.MustCompile(`(?i)(^|[/\s])(vllm|llama-server|llama_cpp\.server|litellm)(\s|$)|vllm\.entrypoints|-m\s+llama_cpp\.server`)
var modelServerKey = regexp.MustCompile(`--api[-_]key|--master[-_]key|--config[= ]`)

// wideHost reports whether a bind value names every interface.
func wideHost(h string) bool {
	h = strings.Trim(strings.TrimSpace(h), `"'[]`)
	return h == "0.0.0.0" || h == "::" || h == "*"
}

// aiServiceFindings judges one service definition. relevant is true when
// the definition belongs to one of the AI tools this check knows.
func aiServiceFindings(d serviceDef) (bad []string, relevant bool) {
	if v, ok := envFold(d.Env, "OLLAMA_HOST"); ok {
		relevant = true
		// Inside a container 0.0.0.0 is required; exposure then depends on
		// the published ports, which NET-AI-001 sees as sockets.
		// Ollama (envconfig.Host) falls back to 127.0.0.1 only when the
		// value has no host and no port. A bare ":port" keeps the empty
		// host, which listens on every interface.
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if h := hostOf(v); !d.Compose && v != "" && !loopbackHost(h) {
			bad = append(bad, "OLLAMA_HOST="+v+": the model API, which has no login, listens beyond loopback")
		}
	}
	if v, ok := envFold(d.Env, "OLLAMA_ORIGINS"); ok {
		relevant = true
		for _, o := range listTokens(v) {
			if o == "*" {
				bad = append(bad, "OLLAMA_ORIGINS=*: any website a user of this machine visits may call the model API")
			}
		}
	}
	if v, ok := envFold(d.Env, "WEBUI_AUTH"); ok {
		relevant = true
		if strings.EqualFold(v, "false") || v == "0" {
			bad = append(bad, "Open WebUI runs with its login turned off (the WEBUI_AUTH variable is "+strings.ToLower(v)+")")
		}
	}
	if v, ok := envFold(d.Env, "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED"); ok {
		relevant = true
		if strings.EqualFold(v, "true") {
			bad = append(bad, "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true: Weaviate accepts requests with no credentials")
		}
	}
	if !d.Compose && modelServer.MatchString(d.Cmd) {
		relevant = true
		if m := argHost.FindStringSubmatch(d.Cmd); m != nil && wideHost(m[1]) && !modelServerKey.MatchString(d.Cmd) {
			_, envKey := envFold(d.Env, "VLLM_API_KEY")
			_, envKey2 := envFold(d.Env, "LLAMA_API_KEY")
			_, envKey3 := envFold(d.Env, "LITELLM_MASTER_KEY")
			if !envKey && !envKey2 && !envKey3 {
				bad = append(bad, "the model server is started on "+m[1]+" with no API key option")
			}
		}
	}
	return bad, relevant
}

var qdrantFiles = []string{"/etc/qdrant/config.yaml", "/opt/qdrant/config/config.yaml", "/opt/qdrant/config/production.yaml"}

// qdrantFindings judges Qdrant's configuration: an API key, or a loopback
// bind. The default host is 0.0.0.0 and the default is no key.
func qdrantFindings(fs []collect.ConfigFile, defs []serviceDef) (bad, notes []string) {
	key := false
	if v, ok := lastValue(fs, "api_key"); ok && v != "" {
		key = true
	}
	host, hostSet := lastValue(fs, "host")
	for _, d := range defs {
		if v, ok := envFold(d.Env, "QDRANT__SERVICE__API_KEY"); ok && v != "" {
			key = true
		}
		if v, ok := envFold(d.Env, "QDRANT__SERVICE__HOST"); ok && !d.Compose {
			host, hostSet = v, true
		}
	}
	switch {
	case key:
		notes = append(notes, "an API key is configured")
	case hostSet && loopbackHost(host):
		notes = append(notes, "no API key, but the service host is loopback ("+host+")")
	case hostSet:
		bad = append(bad, "no api_key is set and service.host is "+host)
	default:
		bad = append(bad, "no api_key is set and service.host is not set (the default is 0.0.0.0)")
	}
	return bad, notes
}

func aiConfigRun(ctx context.Context, s sys.System) []check.Result {
	defs, res := serviceDefs(ctx, s)
	for _, d := range defs {
		bad, relevant := aiServiceFindings(d)
		switch {
		case len(bad) > 0:
			res = append(res, check.FailR(d.Where, "An AI service is configured without access control", bad...))
		case relevant && !d.Complete:
			res = append(res, check.IncompleteR(d.Where, "The service definition was truncated or unreadable"))
		case relevant:
			res = append(res, check.PassR(d.Where, "The AI service settings found here keep access control on"))
		}
	}
	w := check.Watch(s)
	if fs := collect.ReadConfigs(ctx, w, qdrantFiles...); len(fs) > 0 {
		bad, notes := qdrantFindings(fs, defs)
		switch {
		case len(bad) > 0:
			res = append(res, check.FailR(fs[0].Path, "Qdrant accepts requests from the network with no API key", bad...))
		case anyIncomplete(fs):
			res = append(res, check.IncompleteR(fs[0].Path, "Configuration input was truncated"))
		default:
			res = append(res, check.PassR(fs[0].Path, "Qdrant requires an API key or listens on loopback only", notes...))
		}
	}
	if len(res) == 0 {
		res = []check.Result{check.SkipR("AI service configuration", "No Ollama, Open WebUI, Qdrant, Weaviate or model server configuration was found")}
	}
	return w.Judge(res)
}

// ---------- MCP ----------

var mcpWord = regexp.MustCompile(`(?i)(^|[^a-z0-9])mcp([^a-z0-9]|$)|fastmcp|mcp[-_](server|proxy|gateway)|supergateway`)
var mcpNetTransport = regexp.MustCompile(`(?i)--transport[= ]+"?(sse|http|streamable[-_]http)|--sse\b|--http\b|--streamable|mcp-proxy|supergateway|--port[= ]+\d+`)
var mcpAuthArg = regexp.MustCompile(`(?i)--(auth|api[-_]key|token|oauth|bearer|jwt)[-a-z]*`)
var mcpAuthEnv = regexp.MustCompile(`(?i)AUTH|TOKEN|API_?KEY|OAUTH|BEARER|JWT|SECRET`)

// mcpServerFindings judges one service definition that starts an MCP server
// with a network transport (HTTP or SSE, not stdio).
func mcpServerFindings(d serviceDef) (bad []string, relevant bool) {
	if !mcpWord.MatchString(d.Cmd) || !mcpNetTransport.MatchString(d.Cmd) {
		return nil, false
	}
	wide := ""
	if d.Compose {
		if len(d.Ports) > 0 {
			wide = "published port " + strings.Join(d.Ports, ", ")
		}
	} else {
		if m := argHost.FindStringSubmatch(d.Cmd); m != nil && !loopbackHost(m[1]) {
			wide = "bound to " + m[1]
		}
		for _, name := range []string{"HOST", "FASTMCP_HOST", "MCP_HOST"} {
			if v, ok := envFold(d.Env, name); ok && v != "" && !loopbackHost(v) {
				wide = name + "=" + v
			}
		}
	}
	if wide == "" {
		return nil, true
	}
	if mcpAuthArg.MatchString(d.Cmd) {
		return nil, true
	}
	for k := range d.Env {
		if mcpAuthEnv.MatchString(k) {
			return nil, true
		}
	}
	return []string{"an HTTP or SSE MCP server is reachable from the network (" + wide + ") and no authentication option or variable is set for it"}, true
}

// mcpClientFiles are the configuration files of common MCP clients, which
// may hold access tokens for the servers they connect to.
var mcpClientFiles = []string{
	"/home/*/.cursor/mcp.json", "/home/*/.claude.json", "/home/*/.config/Claude/claude_desktop_config.json",
	"/home/*/.codeium/windsurf/mcp_config.json", "/home/*/.gemini/settings.json", "/home/*/.codex/config.toml",
	"/home/*/.vscode/mcp.json", "/home/*/.config/mcp/*.json", "/etc/mcp/*.json",
}

// mcpSecretKey matches a JSON or TOML key whose name ends in a credential
// word (apiKey, GITHUB_TOKEN, Authorization; not tokenUsageNote) with a
// quoted value, which mcpSecretValue then judges.
var mcpSecretKey = regexp.MustCompile(`(?i)(?:^|[\s{,\[])"?[a-z0-9_.-]*(?:token|api[_-]?key|secret|password|passwd|authorization|bearer)"?\s*[:=]\s*"([^"]*)"`)
var mcpAuthScheme = regexp.MustCompile(`(?i)^(bearer|basic|token)\s+`)

// mcpSecretValue reports whether a value looks like a stored credential: at
// least 8 characters with no spaces after an optional Bearer, Basic or token
// prefix, and not a $VAR, ${VAR} or {{var}} reference or a placeholder.
func mcpSecretValue(v string) bool {
	v = mcpAuthScheme.ReplaceAllString(strings.TrimSpace(v), "")
	l := strings.ToLower(v)
	if len(v) < 8 || strings.ContainsAny(v, " \t$<>") || strings.Contains(v, "{{") {
		return false
	}
	for _, p := range []string{"your", "xxx", "changeme", "replace", "example", "placeholder"} {
		if strings.HasPrefix(l, p) {
			return false
		}
	}
	return true
}

// mcpHoldsSecret reports whether a client configuration holds a literal
// credential. The value never leaves this function.
func mcpHoldsSecret(data []byte) bool {
	for _, m := range mcpSecretKey.FindAllSubmatch(data, -1) {
		if mcpSecretValue(string(m[1])) {
			return true
		}
	}
	return false
}

// othersCanReach reports whether every parent folder of p, up to /, has the
// search (execute) bit for others, from metadata alone. why is set when that
// cannot be decided: a parent that is a symbolic link (never followed) or
// whose metadata cannot be read.
func othersCanReach(s sys.System, p string) (reach bool, why string) {
	for d := path.Dir(p); ; d = path.Dir(d) {
		st, err := s.Stat(d)
		switch {
		case err != nil:
			return false, "The metadata of the parent folder " + d + " could not be read, so the file was not opened"
		case st.Mode&fs.ModeSymlink != 0:
			return false, "The parent folder " + d + " is a symbolic link, which is not followed, so the file was not opened"
		case st.Mode.Perm()&0o001 == 0:
			return false, ""
		}
		if d == "/" || d == "." {
			return true, ""
		}
	}
}

func mcpRun(ctx context.Context, s sys.System) []check.Result {
	defs, res := serviceDefs(ctx, s)
	for _, d := range defs {
		bad, relevant := mcpServerFindings(d)
		switch {
		case len(bad) > 0:
			res = append(res, check.FailR(d.Where, "An MCP server appears to be reachable from the network without authentication", bad...))
		case relevant && !d.Complete:
			res = append(res, check.IncompleteR(d.Where, "The service definition was truncated or unreadable"))
		case relevant:
			res = append(res, check.PassR(d.Where, "The MCP server is limited to loopback or has an authentication setting"))
		}
	}
	var paths []string
	for _, p := range mcpClientFiles {
		m, _ := s.Glob(p)
		paths = append(paths, m...)
	}
	sort.Strings(paths)
	for _, p := range paths {
		st, err := s.Stat(p)
		if err != nil {
			continue
		}
		// Least privilege: these files belong to user accounts and may hold
		// tokens. A link is never followed, and a file is opened only when
		// every local account could really read it (read bit for others on
		// the file, search bit for others on every parent folder); otherwise
		// metadata is all that is looked at.
		if st.Mode&fs.ModeSymlink != 0 {
			res = append(res, check.IncompleteR(p, "The path is a symbolic link, which is not followed"))
			continue
		}
		if !st.Mode.IsRegular() {
			continue
		}
		if st.Mode.Perm()&0o004 == 0 {
			res = append(res, check.PassR(p, "The file is not readable by every local account; its contents were not read"))
			continue
		}
		if reach, why := othersCanReach(s, p); why != "" {
			res = append(res, check.IncompleteR(p, why))
			continue
		} else if !reach {
			res = append(res, check.PassR(p, "A parent folder is closed to other local accounts, so they cannot read the file; its contents were not read"))
			continue
		}
		r, err := sys.ReadFileNoFollow(ctx, s, p)
		if err != nil {
			res = append(res, check.IncompleteR(p, "The file could not be read"))
			continue
		}
		switch {
		case mcpHoldsSecret(r.Data):
			// The path only: the token itself is never put into a result.
			res = append(res, check.FailR(p, "An MCP client configuration file that holds a credential is readable by every local account", "mode "+st.Mode.Perm().String()))
		case !r.Complete:
			res = append(res, check.IncompleteR(p, "Configuration input was truncated"))
		default:
			res = append(res, check.PassR(p, "No literal credential was found in this MCP client configuration"))
		}
	}
	if len(res) == 0 {
		return []check.Result{check.SkipR("MCP", "No network MCP server definition or MCP client configuration was found")}
	}
	return res
}

func init() {
	check.Register(&check.Check{
		ID:        "NET-AI-003",
		Title:     "AI Service Configured Without Access Control",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatIdentity,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
		Summary:   "A self-hosted AI service is configured to listen beyond loopback with no login, to accept any browser origin, or with its login turned off.",
		Rationale: "Model servers and vector databases usually ship with no login because they expect to be reached only from the same machine. Once the bind address, the allowed origins or the login switch is changed, anyone who can reach the port can use the models and the computing power, read stored documents and embeddings, and pull or delete models.",
		Detection: "Reads systemd service units and Docker Compose files found in the usual application folders, and Qdrant's config.yaml. It flags OLLAMA_HOST set to a non-loopback address in a unit (a value with a port and no host, such as :11434, listens on every interface), OLLAMA_ORIGINS containing *, WEBUI_AUTH=False (Open WebUI), AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true (Weaviate), a vLLM, llama.cpp or LiteLLM server started on every interface with no API key option, and Qdrant with no api_key on a non-loopback host. One result is given per service found. No request is sent to any service.",
		Fix:       "Ollama: remove OLLAMA_HOST or set it to 127.0.0.1, and list exact origins in OLLAMA_ORIGINS. Open WebUI: remove WEBUI_AUTH=False. Qdrant: set service.api_key and enable TLS, or set service.host to 127.0.0.1. Weaviate: set AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED to false and enable API key or OIDC authentication. Model servers: bind to 127.0.0.1 or set an API key. Publish to other machines only through a reverse proxy with authentication and TLS.",
		Verify:    "systemctl show <unit> -p Environment  and the Compose file show none of these settings, and a request from another machine without credentials is refused.",
		Refs: []check.Ref{
			{Title: "Ollama Documentation, FAQ (How do I configure Ollama server?)", URL: "https://docs.ollama.com/faq"},
			{Title: "Open WebUI, Environment Variable Configuration (WEBUI_AUTH)", URL: "https://docs.openwebui.com/reference/env-configuration"},
			{Title: "Qdrant Documentation, Security", URL: "https://qdrant.tech/documentation/security/"},
			{Title: "Weaviate Documentation, Authentication", URL: "https://docs.weaviate.io/deploy/configuration/authentication"},
			{Title: "vLLM Documentation, Security", URL: "https://docs.vllm.ai/en/latest/usage/security.html"},
		},
		Standards: check.Standards{CWE: []string{"CWE-306", "CWE-1188", "CWE-942"}, OWASP: []string{"A07:2025", "A02:2025"}, NIST: []string{"IA-2", "AC-3", "SC-7", "CM-6"}, CISTopic: "Require authentication for administrative and code execution interfaces"},
		Run:       withUnitsGap(aiConfigRun),
	})
	check.Register(&check.Check{
		ID:        "NET-AI-004",
		Title:     "MCP Server Without Authentication or Exposed MCP Client Credentials",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		Category:  check.CatIdentity,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "An HTTP or SSE Model Context Protocol server is reachable from the network with no authentication setting, or an MCP client configuration file holding a credential is readable by every local account.",
		Rationale: "An MCP server gives an AI assistant tools: reading files, running queries, calling other services. Reached from the network without authentication, those tools work for anyone. MCP client configuration files often carry the access tokens of the services they connect to, so a world-readable file hands those tokens to every local account.",
		Detection: "Reads systemd service units and Docker Compose files for a command that starts an MCP server with an HTTP or SSE transport, bound to a non-loopback address (or, in Compose, published on a non-loopback port), with no authentication option and no authentication variable. This part is a best effort match on command lines and should be confirmed by hand. It also looks at the configuration files of common MCP clients in home folders and in /etc/mcp, using file metadata only. A file is opened only when every local account could really read it: the file has the read bit for others and every parent folder up to / has the search (execute) bit for others. Otherwise the check passes without opening the file. A symbolic link, as the file or as any parent folder, is not followed and is reported as incomplete. In an opened file a credential is a key whose name ends in token, api key, secret, password, passwd, authorization or bearer, with a quoted literal value of at least 8 characters that has no spaces and is not a variable reference or a placeholder. Only the path and the file mode are reported; the credential is never copied.",
		Fix:       "Bind the MCP server to 127.0.0.1, or put it behind a reverse proxy that requires authentication, or enable the server's own token or OAuth support. Set client configuration files to mode 600 (chmod 600 <file>) and prefer environment variable references to literal tokens.",
		Verify:    "ss -tlnp  shows the MCP port on 127.0.0.1 only, and  stat -c '%a %n' <file>  shows 600 for each client configuration file.",
		Refs: []check.Ref{
			{Title: "Model Context Protocol Specification, Security Best Practices", URL: "https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices"},
			{Title: "Model Context Protocol Specification, Transports (Security Warning)", URL: "https://modelcontextprotocol.io/specification/2025-06-18/basic/transports"},
		},
		Standards: check.Standards{CWE: []string{"CWE-306", "CWE-732", "CWE-312"}, OWASP: []string{"A07:2025", "A01:2025"}, NIST: []string{"IA-2", "AC-3", "AC-6", "IA-5"}, CISTopic: "Require authentication for administrative and code execution interfaces"},
		Run:       withUnitsGap(mcpRun),
	})
}
