package network

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func unit(exec string, env ...string) string {
	s := "[Service]\nUser=svc\nExecStart=" + exec + "\n"
	for _, e := range env {
		s += "Environment=" + e + "\n"
	}
	return s
}

func TestRemoteServiceChecks(t *testing.T) {
	runReviewCases(t, []reviewCase{
		{"snmp public", "NET-SVC-005", map[string]string{"/etc/snmp/snmpd.conf": "rocommunity public\n"}, check.Fail},
		{"snmp public on loopback source", "NET-SVC-005", map[string]string{"/etc/snmp/snmpd.conf": "rocommunity public 127.0.0.1\nrocommunity6 public ::1\n"}, check.Pass},
		{"snmp agent on loopback", "NET-SVC-005", map[string]string{"/etc/snmp/snmpd.conf": "agentaddress 127.0.0.1,[::1]\nrocommunity public\n"}, check.Pass},
		{"snmp custom community, no source", "NET-SVC-005", map[string]string{"/etc/snmp/snmpd.conf": "rwcommunity lab-made-up-value\n"}, check.Fail},
		{"snmp custom community with source", "NET-SVC-005", map[string]string{"/etc/snmp/snmpd.conf": "rocommunity lab-made-up-value 10.0.0.5\n"}, check.Pass},
		{"snmp com2sec default public", "NET-SVC-005", map[string]string{"/etc/snmp/snmpd.conf": "com2sec notConfigUser default public\n"}, check.Fail},
		{"snmp v3 only", "NET-SVC-005", map[string]string{"/etc/snmp/snmpd.conf": "# rocommunity public\nrouser monitor priv\n"}, check.Pass},
		{"snmp absent", "NET-SVC-005", map[string]string{}, check.Skip},

		{"rsync open module", "NET-SVC-006", map[string]string{"/etc/rsyncd.conf": "[data]\npath = /srv/data\n"}, check.Fail},
		{"rsync global hosts allow inherited", "NET-SVC-006", map[string]string{"/etc/rsyncd.conf": "hosts allow = 10.0.0.0/24\n[data]\npath = /srv/data\n"}, check.Pass},
		{"rsync writable with hosts only", "NET-SVC-006", map[string]string{"/etc/rsyncd.conf": "[data]\npath = /srv/data\nread only = false\nhosts allow = 10.0.0.5\n"}, check.Fail},
		{"rsync hosts allow star", "NET-SVC-006", map[string]string{"/etc/rsyncd.conf": "[data]\npath = /srv/data\nhosts allow = *\n"}, check.Fail},
		{"rsync loopback daemon", "NET-SVC-006", map[string]string{"/etc/rsyncd.conf": "address = 127.0.0.1\n[data]\npath = /srv/data\n"}, check.Pass},

		{"xrdp low", "NET-SVC-007", map[string]string{"/etc/xrdp/xrdp.ini": "[Globals]\ncrypt_level=low\n"}, check.Fail},
		{"xrdp stock high", "NET-SVC-007", map[string]string{"/etc/xrdp/xrdp.ini": "[Globals]\nsecurity_layer=negotiate\ncrypt_level=high\n; crypt_level=low\n"}, check.Pass},
		{"tigervnc none in Perl form, localhost turned off", "NET-SVC-007", map[string]string{"/etc/tigervnc/vncserver-config-defaults": "$SecurityTypes = \"None\";\n$localhost = \"no\";\n"}, check.Fail},
		// tigervncserver(1): with -localhost not given, the Debian wrapper
		// listens on loopback only when a None type is allowed.
		{"tigervnc none in Perl form, wrapper default", "NET-SVC-007", map[string]string{"/etc/tigervnc/vncserver-config-defaults": "$SecurityTypes = \"None\";\n"}, check.Pass},
		{"tigervnc none on loopback", "NET-SVC-007", map[string]string{"/home/dev/.vnc/config": "securitytypes=none\nlocalhost\n"}, check.Pass},
		{"x11vnc -nopw unit", "NET-SVC-007", map[string]string{"/etc/systemd/system/x11vnc.service": unit("/usr/bin/x11vnc -forever -nopw -display :0")}, check.Fail},
		{"x11vnc with password file", "NET-SVC-007", map[string]string{"/etc/systemd/system/x11vnc.service": unit("/usr/bin/x11vnc -forever -rfbauth /etc/x11vnc.pass -display :0")}, check.Pass},
	})
}

func TestBrokerCheck(t *testing.T) {
	runReviewCases(t, []reviewCase{
		{"mosquitto 2 stock (loopback, no listener)", "NET-MQ-001", map[string]string{"/etc/mosquitto/mosquitto.conf": "pid_file /run/mosquitto/mosquitto.pid\npersistence true\npersistence_location /var/lib/mosquitto/\nlog_dest file /var/log/mosquitto/mosquitto.log\ninclude_dir /etc/mosquitto/conf.d\n"}, check.Pass},
		{"mosquitto anonymous in conf.d", "NET-MQ-001", map[string]string{"/etc/mosquitto/mosquitto.conf": "persistence true\n", "/etc/mosquitto/conf.d/net.conf": "listener 1883 0.0.0.0\nallow_anonymous true\n"}, check.Fail},
		{"mosquitto anonymous on loopback listener", "NET-MQ-001", map[string]string{"/etc/mosquitto/mosquitto.conf": "listener 1883 127.0.0.1\nallow_anonymous true\n"}, check.Pass},
		{"kafka stock (listeners commented)", "NET-MQ-001", map[string]string{"/opt/kafka/config/server.properties": "broker.id=0\n#listeners=PLAINTEXT://:9092\nlog.dirs=/tmp/kafka-logs\n"}, check.Fail},
		{"kafka plaintext on loopback", "NET-MQ-001", map[string]string{"/etc/kafka/server.properties": "listeners=PLAINTEXT://127.0.0.1:9092\n"}, check.Pass},
		{"kafka named listener mapped to plaintext", "NET-MQ-001", map[string]string{"/etc/kafka/server.properties": "listeners=INTERNAL://0.0.0.0:9092\nlistener.security.protocol.map=INTERNAL:PLAINTEXT\n"}, check.Fail},
		{"kafka sasl_ssl", "NET-MQ-001", map[string]string{"/etc/kafka/server.properties": "listeners=CLIENT://0.0.0.0:9093\nlistener.security.protocol.map=CLIENT:SASL_SSL\n"}, check.Pass},
		{"nats no auth", "NET-MQ-001", map[string]string{"/etc/nats/nats-server.conf": "# client port\nport: 4222\n"}, check.Fail},
		{"nats auth inside cluster block only", "NET-MQ-001", map[string]string{"/etc/nats/nats-server.conf": "port: 4222\ncluster {\n  authorization {\n    user: route\n  }\n}\n"}, check.Fail},
		{"nats loopback", "NET-MQ-001", map[string]string{"/etc/nats/nats-server.conf": "listen: 127.0.0.1:4222\n"}, check.Pass},
		{"nats accounts", "NET-MQ-001", map[string]string{"/etc/nats/nats-server.conf": "port: 4222\naccounts {\n  APP: { users: [ {user: a, password: $A} ] }\n}\n"}, check.Pass},
		{"rabbitmq guest remote", "NET-MQ-001", map[string]string{"/etc/rabbitmq/rabbitmq.conf": "loopback_users.guest = false\n"}, check.Fail},
		{"rabbitmq classic empty list", "NET-MQ-001", map[string]string{"/etc/rabbitmq/rabbitmq.config": "[{rabbit, [{loopback_users, []}]}].\n"}, check.Fail},
		{"rabbitmq commented", "NET-MQ-001", map[string]string{"/etc/rabbitmq/rabbitmq.conf": "# loopback_users = none\nlisteners.tcp.default = 5672\n"}, check.Pass},
		{"no broker", "NET-MQ-001", map[string]string{}, check.Skip},
	})
}

func TestAIConfigCheck(t *testing.T) {
	const svc = "/etc/systemd/system/"
	runReviewCases(t, []reviewCase{
		{"ollama default unit", "NET-AI-003", map[string]string{svc + "ollama.service": unit("/usr/local/bin/ollama serve", "\"PATH=/usr/bin\"")}, check.Skip},
		{"ollama wide host", "NET-AI-003", map[string]string{svc + "ollama.service": unit("/usr/local/bin/ollama serve", "\"OLLAMA_HOST=0.0.0.0\"")}, check.Fail},
		{"ollama host in drop-in", "NET-AI-003", map[string]string{svc + "ollama.service": unit("/usr/local/bin/ollama serve"), svc + "ollama.service.d/override.conf": "[Service]\nEnvironment=\"OLLAMA_HOST=0.0.0.0:11434\"\n"}, check.Fail},
		{"ollama exact origins", "NET-AI-003", map[string]string{svc + "ollama.service": unit("/usr/local/bin/ollama serve", "\"OLLAMA_ORIGINS=https://chat.example.test\"")}, check.Pass},
		{"ollama in a container needs 0.0.0.0", "NET-AI-003", map[string]string{"/opt/ai/compose.yaml": "services:\n  ollama:\n    image: ollama/ollama\n    environment:\n      - OLLAMA_HOST=0.0.0.0\n"}, check.Pass},
		{"open webui auth off, map form", "NET-AI-003", map[string]string{"/srv/chat/docker-compose.yml": "services:\n  ui:\n    image: ghcr.io/open-webui/open-webui:main\n    environment:\n      WEBUI_AUTH: \"False\"\n"}, check.Fail},
		{"vllm wide without key", "NET-AI-003", map[string]string{svc + "vllm.service": unit("/opt/venv/bin/vllm serve org/model --host 0.0.0.0 --port 8000")}, check.Fail},
		{"vllm wide with key", "NET-AI-003", map[string]string{svc + "vllm.service": unit("/opt/venv/bin/vllm serve org/model --host 0.0.0.0 --api-key lab-made-up-value")}, check.Pass},
		{"qdrant stock config", "NET-AI-003", map[string]string{"/etc/qdrant/config.yaml": "storage:\n  storage_path: ./storage\nservice:\n  host: 0.0.0.0\n  http_port: 6333\n  # api_key: your_secret_api_key_here\n"}, check.Fail},
		{"qdrant with key", "NET-AI-003", map[string]string{"/etc/qdrant/config.yaml": "service:\n  host: 0.0.0.0\n  api_key: lab-made-up-value\n"}, check.Pass},
	})
}

func TestMCPCheck(t *testing.T) {
	const svc = "/etc/systemd/system/"
	const client = "/home/dev/.cursor/mcp.json"
	literal := `{"mcpServers":{"a":{"env":{"API_TOKEN":"lab-made-up-value"}}}}`
	runReviewCases(t, []reviewCase{
		{"stdio server is out of scope", "NET-AI-004", map[string]string{svc + "mcp.service": unit("/usr/local/bin/mcp-server-git --repository /srv/repo")}, check.Skip},
		{"sse on every interface", "NET-AI-004", map[string]string{svc + "mcp.service": unit("/usr/local/bin/fastmcp run server.py --transport sse --host 0.0.0.0")}, check.Fail},
		{"sse on loopback", "NET-AI-004", map[string]string{svc + "mcp.service": unit("/usr/local/bin/fastmcp run server.py --transport sse --host 127.0.0.1")}, check.Pass},
		{"sse wide with a token variable", "NET-AI-004", map[string]string{svc + "mcp.service": unit("/usr/local/bin/fastmcp run server.py --transport http --host 0.0.0.0", "MCP_AUTH_TOKEN_FILE=/etc/mcp/token")}, check.Pass},
		{"compose published port", "NET-AI-004", map[string]string{"/opt/mcp/compose.yml": "services:\n  gw:\n    image: example/mcp-proxy\n    command: mcp-proxy --port 8080 -- uvx mcp-server-fetch\n    ports:\n      - \"8080:8080\"\n"}, check.Fail},
		{"compose loopback port", "NET-AI-004", map[string]string{"/opt/mcp/compose.yml": "services:\n  gw:\n    image: example/mcp-proxy\n    command: mcp-proxy --port 8080 -- uvx mcp-server-fetch\n    ports:\n      - \"127.0.0.1:8080:8080\"\n"}, check.Pass},
	})
	for _, c := range []struct {
		mode fs.FileMode
		want check.Status
	}{{0o644, check.Fail}, {0o600, check.Pass}, {0o640, check.Pass}} {
		f := mcpClientFake(client, literal, c.mode, 0o755)
		got, ev := worst(t, "NET-AI-004", f)
		if got != c.want {
			t.Errorf("client file mode %o: got %s, want %s\n%s", c.mode, got, c.want, ev)
		}
		if strings.Contains(ev, "lab-made-up-value") {
			t.Errorf("client file mode %o: the credential value leaked into the result:\n%s", c.mode, ev)
		}
	}
}

func TestMonitoringCheck(t *testing.T) {
	const svc = "/etc/systemd/system/prometheus.service"
	runReviewCases(t, []reviewCase{
		{"prometheus plain", "NET-MON-001", map[string]string{svc: unit("/usr/bin/prometheus --config.file=/etc/prometheus/prometheus.yml")}, check.Pass},
		{"prometheus admin api, default listen", "NET-MON-001", map[string]string{svc: unit("/usr/bin/prometheus --web.enable-admin-api")}, check.Fail},
		{"prometheus lifecycle on loopback", "NET-MON-001", map[string]string{svc: unit("/usr/bin/prometheus --web.enable-lifecycle --web.listen-address=127.0.0.1:9090")}, check.Pass},
		{"prometheus Debian ARGS", "NET-MON-001", map[string]string{svc: unit("/usr/bin/prometheus $ARGS"), "/etc/default/prometheus": "ARGS=\"--web.enable-lifecycle\"\n"}, check.Fail},
		{"prometheus admin api behind basic auth", "NET-MON-001", map[string]string{svc: unit("/usr/bin/prometheus --web.enable-admin-api --web.config.file=/etc/prometheus/web.yml"), "/etc/prometheus/web.yml": "basic_auth_users:\n  admin: $2y$10$labmadeupvalue\n"}, check.Pass},
		{"grafana stock (all commented)", "NET-MON-001", map[string]string{"/etc/grafana/grafana.ini": "[security]\n;admin_user = admin\n;admin_password = admin\n[auth.anonymous]\n;enabled = false\n;org_role = Viewer\n"}, check.Pass},
		{"grafana anonymous", "NET-MON-001", map[string]string{"/etc/grafana/grafana.ini": "[auth.anonymous]\nenabled = true\n"}, check.Fail},
		{"grafana default password set", "NET-MON-001", map[string]string{"/etc/grafana/grafana.ini": "[security]\nadmin_password = admin\n"}, check.Fail},
		{"kibana stock (all commented)", "NET-MON-001", map[string]string{"/etc/kibana/kibana.yml": "#server.port: 5601\n#server.host: \"localhost\"\n"}, check.Pass},
		{"kibana wide, engine security off", "NET-MON-001", map[string]string{"/etc/kibana/kibana.yml": "server.host: 0.0.0.0\n", "/etc/elasticsearch/elasticsearch.yml": "xpack.security.enabled: false\n"}, check.Fail},
		{"kibana wide, security on", "NET-MON-001", map[string]string{"/etc/kibana/kibana.yml": "server.host: 0.0.0.0\n"}, check.Pass},
		{"opensearch dashboards wide, plugin disabled", "NET-MON-001", map[string]string{"/etc/opensearch-dashboards/opensearch_dashboards.yml": "server.host: 0.0.0.0\n", "/etc/opensearch/opensearch.yml": "plugins.security.disabled: true\n"}, check.Fail},
		{"nothing installed", "NET-MON-001", map[string]string{}, check.Skip},
	})
}

// A machine with more service units than one scan reads may start a service
// from a unit that was never seen, so a Pass or Skip that rests on the units
// is not confirmed.
func TestUnitChecksReportUnreadUnits(t *testing.T) {
	for _, id := range []string{"NET-AI-003", "NET-AI-004", "NET-SVC-007", "NET-MON-001"} {
		files := map[string]string{}
		for i := 0; i < 450; i++ {
			files[fmt.Sprintf("/usr/lib/systemd/system/pkg%04d.service", i)] = unit("/usr/bin/true")
		}
		if got, ev := worst(t, id, &sys.Fake{Files: files}); got != check.Incomplete {
			t.Errorf("%s with unread units: got %s, want incomplete\n%s", id, got, ev)
		}
		few := map[string]string{"/usr/lib/systemd/system/pkg.service": unit("/usr/bin/true")}
		if got, ev := worst(t, id, &sys.Fake{Files: few}); got != check.Skip {
			t.Errorf("%s with every unit read: got %s, want skip\n%s", id, got, ev)
		}
	}
}
