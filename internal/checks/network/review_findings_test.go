package network

import (
	"context"
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Regression tests for the independent review of 2026-12-09.

// mcpClientFake holds one MCP client file with the given mode. Every parent
// folder is 0755 except the home folder (/home/<user>), which gets homeMode.
func mcpClientFake(file, content string, mode, homeMode fs.FileMode) *sys.Fake {
	f := &sys.Fake{Files: map[string]string{file: content}, Infos: map[string]sys.FileInfo{file: {Path: file, Mode: mode, UID: 1000}}}
	for d := path.Dir(file); ; d = path.Dir(d) {
		m := fs.FileMode(0o755)
		if path.Dir(d) == "/home" {
			m = homeMode
		}
		f.Infos[d] = sys.FileInfo{Path: d, Mode: fs.ModeDir | m, IsDir: true}
		if d == "/" {
			return f
		}
	}
}

// noReadFake fails the test when the named file is opened.
type noReadFake struct {
	*sys.Fake
	t    *testing.T
	file string
}

func (n noReadFake) ReadFile(ctx context.Context, p string) (sys.ReadResult, error) {
	if p == n.file {
		n.t.Errorf("%s was opened", p)
	}
	return n.Fake.ReadFile(ctx, p)
}
func (n noReadFake) ReadFileNoFollow(ctx context.Context, p string) (sys.ReadResult, error) {
	return n.ReadFile(ctx, p)
}

func TestMCPClientFileOpenedOnlyWhenOthersCanReallyReadIt(t *testing.T) {
	const client = "/home/ann/.cursor/mcp.json"
	const token = `{"mcpServers":{"a":{"headers":{"Authorization":"Bearer lab-made-up-value"}}}}`
	run := func(f *sys.Fake, mayOpen bool) check.Result {
		t.Helper()
		var s sys.System = f
		if !mayOpen {
			s = noReadFake{f, t, client}
		}
		rs := check.Get("NET-AI-004").Run(context.Background(), s)
		if len(rs) != 1 {
			t.Fatalf("want one result, got %+v", rs)
		}
		return rs[0]
	}
	if r := run(mcpClientFake(client, token, 0o644, 0o755), true); r.Status != check.Fail {
		t.Errorf("open home, 0644 file with a token: want fail, got %+v", r)
	}
	if r := run(mcpClientFake(client, token, 0o644, 0o700), false); r.Status != check.Pass {
		t.Errorf("home 0700: want pass without opening, got %+v", r)
	}
	if r := run(mcpClientFake(client, token, 0o644, 0o750), false); r.Status != check.Pass {
		t.Errorf("home 0750: want pass without opening, got %+v", r)
	}
	link := mcpClientFake(client, token, 0o644, 0o755)
	link.Infos["/home"] = sys.FileInfo{Path: "/home", Mode: fs.ModeSymlink | 0o777}
	if r := run(link, false); r.Status != check.Incomplete {
		t.Errorf("symlinked parent: want incomplete without opening, got %+v", r)
	}
	unknown := mcpClientFake(client, token, 0o644, 0o755)
	delete(unknown.Infos, "/home")
	if r := run(unknown, false); r.Status != check.Incomplete {
		t.Errorf("parent with no metadata: want incomplete without opening, got %+v", r)
	}
}

func TestMCPSecretKeyNamesAndValues(t *testing.T) {
	const client = "/home/ann/.cursor/mcp.json"
	for _, tc := range []struct {
		body string
		want check.Status
	}{
		{`{"tokenUsageNote":"see docs"}`, check.Pass},
		{`{"tokenizer":"cl100k_base_v2"}`, check.Pass},
		{`{"mcpServers":{"a":{"env":{"API_TOKEN":"${API_TOKEN}"}}}}`, check.Pass},
		{`{"headers":{"Authorization":"Bearer ${ORDERS_TOKEN}"}}`, check.Pass},
		{`{"env":{"OPENAI_API_KEY":"your-api-key-here"}}`, check.Pass},
		{`{"password":"see the team wiki"}`, check.Pass},
		{`{"env":{"OPENAI_API_KEY":"lab-made-up-value"}}`, check.Fail},
		{`{"apiKey":"lab-made-up-value"}`, check.Fail},
		{`{"headers":{"Authorization":"Bearer lab-made-up-value"}}`, check.Fail},
		{"[mcp_servers.a.env]\nGITHUB_TOKEN = \"lab-made-up-value\"\n", check.Fail},
	} {
		got, ev := worst(t, "NET-AI-004", mcpClientFake(client, tc.body, 0o644, 0o755))
		if got != tc.want {
			t.Errorf("%s: want %s, got %s\n%s", tc.body, tc.want, got, ev)
		}
		if strings.Contains(ev, "lab-made-up-value") {
			t.Errorf("%s: the value leaked into the result", tc.body)
		}
	}
}

func TestReviewFindingsNetwork(t *testing.T) {
	const svc = "/etc/systemd/system/"
	runReviewCases(t, []reviewCase{
		// Ollama keeps an empty host when a port is given, which listens on
		// every interface (envconfig.Host, net.SplitHostPort(":11434")).
		{"ollama port with no host", "NET-AI-003", map[string]string{svc + "ollama.service": unit("/usr/local/bin/ollama serve", "\"OLLAMA_HOST=:11434\"")}, check.Fail},
		{"ollama empty value is the loopback default", "NET-AI-003", map[string]string{svc + "ollama.service": unit("/usr/local/bin/ollama serve", "\"OLLAMA_HOST=\"")}, check.Pass},
		// An every-address rule with a strong method is not a no-password
		// finding; trust and ident from the network are.
		{"pg every address with scram", "NET-DB-004", map[string]string{"/etc/postgresql/16/main/postgresql.conf": "listen_addresses = '*'\n", "/etc/postgresql/16/main/pg_hba.conf": "hostssl all all 0.0.0.0/0 scram-sha-256\n"}, check.Pass},
		{"pg every address with trust", "NET-DB-004", map[string]string{"/etc/postgresql/16/main/postgresql.conf": "listen_addresses = '*'\n", "/etc/postgresql/16/main/pg_hba.conf": "hostssl all all 0.0.0.0/0 trust\n"}, check.Fail},
		{"pg network ident", "NET-DB-004", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "host all all 10.0.0.0/8 ident\n"}, check.Fail},
		{"pg loopback ident", "NET-DB-004", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "host all all 127.0.0.1/32 ident\n"}, check.Pass},
		{"kibana nested host, security off", "NET-MON-001", map[string]string{"/etc/kibana/kibana.yml": "server:\n  host: 0.0.0.0\n  port: 5601\nxpack:\n  security:\n    enabled: false\n"}, check.Fail},
		{"kibana nested loopback host", "NET-MON-001", map[string]string{"/etc/kibana/kibana.yml": "server:\n  host: \"127.0.0.1\"\nxpack.security.enabled: false\n"}, check.Pass},
		{"kibana nested host under another key", "NET-MON-001", map[string]string{"/etc/kibana/kibana.yml": "elasticsearch:\n  host: 0.0.0.0\nxpack.security.enabled: false\n"}, check.Pass},
		{"snmp quoted public with a source", "NET-SVC-005", map[string]string{"/etc/snmp/snmpd.conf": "rocommunity \"public\" 10.0.0.0/8\n"}, check.Fail},
		{"snmp quoted custom name with a quoted source", "NET-SVC-005", map[string]string{"/etc/snmp/snmpd.conf": "rocommunity \"lab-made-up-value\" \"10.0.0.5\"\n"}, check.Pass},
		{"mosquitto unix socket listener", "NET-MQ-001", map[string]string{"/etc/mosquitto/mosquitto.conf": "listener 0 /run/mosquitto/mqtt.sock\nallow_anonymous true\n"}, check.Pass},
		{"mosquitto port 0 on an address is not a socket", "NET-MQ-001", map[string]string{"/etc/mosquitto/mosquitto.conf": "listener 0 0.0.0.0\nallow_anonymous true\n"}, check.Fail},
		{"xrdp low level unused under tls", "NET-SVC-007", map[string]string{"/etc/xrdp/xrdp.ini": "[Globals]\nsecurity_layer=tls\ncrypt_level=low\n"}, check.Pass},
		{"xrdp low level under negotiate", "NET-SVC-007", map[string]string{"/etc/xrdp/xrdp.ini": "[Globals]\nsecurity_layer=negotiate\ncrypt_level=low\n"}, check.Fail},
		{"pg quoted database name, local trust", "NET-DB-024", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "local \"my db\" all trust\n"}, check.Fail},
		{"pg quoted names, peer", "NET-DB-024", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "local \"my db\" \"app user\" peer # trust was here\n"}, check.Pass},
		{"pg cluster not named main", "NET-DB-024", map[string]string{"/etc/postgresql/16/reports/pg_hba.conf": "local all all trust\n"}, check.Fail},
		{"pg trust in an include_dir file", "NET-DB-024", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "local all all peer\ninclude_dir hba.d\n", "/etc/postgresql/16/main/hba.d/10-app.conf": "host all all 127.0.0.1/32 trust\n"}, check.Fail},
		{"pg include_dir with strong rules", "NET-DB-024", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "local all all peer\ninclude_dir hba.d\n", "/etc/postgresql/16/main/hba.d/10-app.conf": "host all all 127.0.0.1/32 scram-sha-256\n"}, check.Pass},
		{"pg include outside the PostgreSQL folders", "NET-DB-024", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "local all all peer\ninclude /srv/hba/extra.conf\n"}, check.Incomplete},
		{"pg network trust in an included file", "NET-DB-004", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "include extra.conf\n", "/etc/postgresql/16/main/extra.conf": "host all all 10.0.0.0/8 trust\n"}, check.Fail},
		{"rsync open module in an included file", "NET-SVC-006", map[string]string{"/etc/rsyncd.conf": "&include /etc/rsyncd.d/data.conf\n[safe]\npath = /srv/a\nhosts allow = 10.0.0.5\n", "/etc/rsyncd.d/data.conf": "[data]\npath = /srv/data\n"}, check.Fail},
		{"rsync included module with its own hosts allow", "NET-SVC-006", map[string]string{"/etc/rsyncd.conf": "&include /etc/rsyncd.d/data.conf\n", "/etc/rsyncd.d/data.conf": "hosts allow = 10.0.0.0/24\n[data]\npath = /srv/data\n"}, check.Pass},
		{"rsync merged global hosts allow", "NET-SVC-006", map[string]string{"/etc/rsyncd.conf": "&merge /etc/rsyncd.d/global.inc\n[data]\npath = /srv/data\n", "/etc/rsyncd.d/global.inc": "hosts allow = 10.0.0.0/24\n"}, check.Pass},
		{"rsync include outside /etc", "NET-SVC-006", map[string]string{"/etc/rsyncd.conf": "hosts allow = 10.0.0.5\n&include /srv/rsync/extra.conf\n[data]\npath = /srv/data\n"}, check.Incomplete},
		{"ollama loopback with port", "NET-AI-003", map[string]string{svc + "ollama.service": unit("/usr/local/bin/ollama serve", "\"OLLAMA_HOST=127.0.0.1:11434\"")}, check.Pass},
	})
}

func TestRsyncIncludeFolder(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{
		"/etc/rsyncd.conf":         "&include /etc/rsyncd.d\n",
		"/etc/rsyncd.d/data.conf":  "[data]\npath = /srv/data\n",
		"/etc/rsyncd.d/notes.text": "[ignored]\npath = /srv/x\n",
	}, Infos: map[string]sys.FileInfo{"/etc/rsyncd.d": {Path: "/etc/rsyncd.d", Mode: fs.ModeDir | 0o755, IsDir: true}}}
	got, ev := worst(t, "NET-SVC-006", f)
	if got != check.Fail || !strings.Contains(ev, "[data]") || strings.Contains(ev, "[ignored]") {
		t.Errorf("module in an &include folder: got %s\n%s", got, ev)
	}
}

// A configuration file in a home folder is never read through a link.
func TestHomeFolderConfigsAreNotReadThroughLinks(t *testing.T) {
	for _, tc := range []struct{ id, link, target, body string }{
		{"NET-SVC-007", "/home/ann/.vnc/config", "/srv/shared/vnc", "securitytypes=none\n"},
		{"NET-AI-002", "/home/ann/.jupyter/jupyter_server_config.py", "/srv/shared/jupyter.py", "c.ServerApp.token = ''\n"},
	} {
		f := &sys.Fake{Files: map[string]string{tc.link: "", tc.target: tc.body}, Infos: map[string]sys.FileInfo{
			tc.link: {Path: tc.link, Mode: fs.ModeSymlink | 0o777, Target: &sys.FileInfo{Path: tc.target, Mode: 0o644}}}}
		delete(f.Files, tc.link)
		f.Files[tc.link] = tc.body
		if got, ev := worst(t, tc.id, f); got == check.Fail {
			t.Errorf("%s read %s through a symbolic link:\n%s", tc.id, tc.link, ev)
		}
		delete(f.Infos, tc.link)
		if got, ev := worst(t, tc.id, f); got != check.Fail {
			t.Errorf("%s: the same content in a regular file must fail, got %s\n%s", tc.id, got, ev)
		}
	}
}
