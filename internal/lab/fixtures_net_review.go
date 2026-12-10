package lab

import (
	"io/fs"

	"github.com/openvapt/openvapt/internal/sys"
)

// Fixtures for the network checks added in the review of 2026-12-09:
// SNMP, rsync, remote desktops (NET-SVC-005 to 007), message brokers
// (NET-MQ-001), AI service and MCP configuration (NET-AI-003, NET-AI-004),
// monitoring consoles (NET-MON-001) and local PostgreSQL trust (NET-DB-024).
//
// This file sorts before fixtures_network.go, so it only adds files that no
// later fixture replaces. Every value that looks like a credential is a
// made-up lab value.

func init() { Register(netReviewVulnerable, netReviewHardened) }

func netReviewVulnerable(f *sys.Fake) {
	// A RHEL-style named.conf next to the Debian one: recursion open to any
	// client (NET-DB-010). Without an ACL BIND limits recursion by default.
	f.Files["/etc/named.conf"] = "options {\n\trecursion yes;\n\tallow-recursion { any; };\n};\n"
	// A second PostgreSQL data folder whose socket rule trusts every local
	// account (NET-DB-024).
	f.Files["/var/lib/pgsql/data/pg_hba.conf"] = "local all all trust\n"

	f.Files["/etc/snmp/snmpd.conf"] = "rocommunity public\nrwcommunity private 10.0.0.0/8\n"
	f.Files["/etc/rsyncd.conf"] = "uid = nobody\n[backup]\n\tpath = /srv/backup\n\tread only = no\n"
	f.Files["/etc/xrdp/xrdp.ini"] = "[Globals]\nsecurity_layer=rdp\ncrypt_level=low\n"
	f.Files["/etc/tigervnc/vncserver-config-defaults"] = "securitytypes=none\n"

	f.Files["/etc/mosquitto/mosquitto.conf"] = "listener 1883\nallow_anonymous true\n"
	f.Files["/etc/kafka/server.properties"] = "broker.id=0\nlisteners=PLAINTEXT://0.0.0.0:9092\n"
	f.Files["/etc/nats/nats-server.conf"] = "port: 4222\nhttp_port: 8222\n"
	f.Files["/etc/rabbitmq/rabbitmq.conf"] = "listeners.tcp.default = 5672\nloopback_users = none\n"

	f.Files["/usr/lib/systemd/system/ollama.service"] = "[Service]\nUser=ollama\nExecStart=/usr/local/bin/ollama serve\nEnvironment=\"OLLAMA_HOST=0.0.0.0:11434\" \"OLLAMA_ORIGINS=*\"\n"
	f.Files["/etc/qdrant/config.yaml"] = "service:\n  host: 0.0.0.0\n  http_port: 6333\n  grpc_port: 6334\n"
	f.Files["/opt/assistant/docker-compose.yml"] = "services:\n  open-webui:\n    image: ghcr.io/open-webui/open-webui:main\n    ports:\n      - \"3000:8080\"\n    environment:\n      - WEBUI_AUTH=False\n  weaviate:\n    image: semitechnologies/weaviate\n    environment:\n      AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: \"true\"\n"

	f.Files["/usr/lib/systemd/system/mcp-files.service"] = "[Service]\nUser=mcp\nExecStart=/usr/local/bin/mcp-server-files --transport sse --host 0.0.0.0 --port 8765\n"
	f.Files["/home/deploy/.cursor/mcp.json"] = "{\"mcpServers\":{\"orders\":{\"url\":\"https://mcp.example.test/sse\",\"headers\":{\"Authorization\":\"Bearer lab-made-up-value\"}}}}\n"
	f.Infos["/home/deploy/.cursor/mcp.json"] = sys.FileInfo{Path: "/home/deploy/.cursor/mcp.json", Mode: 0o644, UID: 1000, GID: 1000}
	// Every parent folder lets other accounts through, so the file is
	// really readable by them (NET-AI-004 opens it only then).
	for _, d := range []string{"/", "/home", "/home/deploy", "/home/deploy/.cursor"} {
		f.Infos[d] = sys.FileInfo{Path: d, Mode: fs.ModeDir | 0o755, IsDir: true}
	}

	f.Files["/usr/lib/systemd/system/prometheus.service"] = "[Service]\nUser=prometheus\nExecStart=/usr/bin/prometheus --config.file=/etc/prometheus/prometheus.yml --web.enable-admin-api --web.enable-lifecycle\n"
	f.Files["/etc/grafana/grafana.ini"] = "[security]\nadmin_user = admin\nadmin_password = admin\n\n[auth.anonymous]\nenabled = true\norg_role = Viewer\n"
	f.Files["/etc/kibana/kibana.yml"] = "server.host: \"0.0.0.0\"\nxpack.security.enabled: false\n"
}

func netReviewHardened(f *sys.Fake) {
	// SNMPv3 only: no community lines.
	f.Files["/etc/snmp/snmpd.conf"] = "agentaddress udp:161\nview systemonly included .1.3.6.1.2.1.1\nrouser monitor priv -V systemonly\n"
	f.Files["/etc/rsyncd.conf"] = "uid = nobody\n[backup]\n\tpath = /srv/backup\n\tread only = yes\n\tauth users = backup\n\tsecrets file = /etc/rsyncd.secrets\n\thosts allow = 10.0.0.5\n"
	f.Files["/etc/xrdp/xrdp.ini"] = "[Globals]\nsecurity_layer=negotiate\ncrypt_level=high\n"
	f.Files["/etc/tigervnc/vncserver-config-defaults"] = "securitytypes=tlsvnc\nlocalhost\n"

	f.Files["/etc/mosquitto/mosquitto.conf"] = "listener 8883\nallow_anonymous false\npassword_file /etc/mosquitto/passwd\n"
	f.Files["/etc/kafka/server.properties"] = "broker.id=0\nlisteners=SASL_SSL://0.0.0.0:9093\n"
	f.Files["/etc/nats/nats-server.conf"] = "listen: 0.0.0.0:4222\nauthorization {\n  users = [\n    {user: orders, password: $ORDERS_PASSWORD}\n  ]\n}\n"
	f.Files["/etc/rabbitmq/rabbitmq.conf"] = "listeners.tcp.default = 5672\n"

	f.Files["/usr/lib/systemd/system/ollama.service"] = "[Service]\nUser=ollama\nExecStart=/usr/local/bin/ollama serve\nEnvironment=\"OLLAMA_HOST=127.0.0.1:11434\"\n"
	f.Files["/etc/qdrant/config.yaml"] = "service:\n  host: 127.0.0.1\n  http_port: 6333\n  grpc_port: 6334\n"
	f.Files["/opt/assistant/docker-compose.yml"] = "services:\n  open-webui:\n    image: ghcr.io/open-webui/open-webui:main@sha256:6f1c2d3e4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0\n    ports:\n      - \"127.0.0.1:3000:8080\"\n    environment:\n      - WEBUI_AUTH=True\n  weaviate:\n    image: semitechnologies/weaviate@sha256:6f1c2d3e4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0\n    environment:\n      AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: \"false\"\n"

	f.Files["/usr/lib/systemd/system/mcp-files.service"] = "[Service]\nUser=mcp\nExecStart=/usr/local/bin/mcp-server-files --transport sse --host 127.0.0.1 --port 8765\n"
	f.Files["/home/deploy/.cursor/mcp.json"] = "{\"mcpServers\":{\"orders\":{\"url\":\"https://mcp.example.test/sse\",\"headers\":{\"Authorization\":\"Bearer lab-made-up-value\"}}}}\n"
	f.Infos["/home/deploy/.cursor/mcp.json"] = sys.FileInfo{Path: "/home/deploy/.cursor/mcp.json", Mode: 0o600, UID: 1000, GID: 1000}

	f.Files["/usr/lib/systemd/system/prometheus.service"] = "[Service]\nUser=prometheus\nExecStart=/usr/bin/prometheus --config.file=/etc/prometheus/prometheus.yml --web.listen-address=127.0.0.1:9090\n"
	f.Files["/etc/grafana/grafana.ini"] = "[security]\n;admin_password = admin\n\n[auth.anonymous]\nenabled = false\n"
	f.Files["/etc/kibana/kibana.yml"] = "server.host: \"localhost\"\n"
}
