package network

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// worst runs a check and returns its worst status and all evidence.
func worst(t *testing.T, id string, f *sys.Fake) (check.Status, string) {
	t.Helper()
	if f.Files == nil {
		f.Files = map[string]string{}
	}
	rank := map[check.Status]int{check.Skip: 0, check.Pass: 1, check.Incomplete: 2, check.Error: 3, check.Fail: 4}
	st := check.Skip
	var ev []string
	for _, r := range check.Get(id).Run(context.Background(), f) {
		if rank[r.Status] > rank[st] {
			st = r.Status
		}
		ev = append(ev, r.Target, r.Message)
		ev = append(ev, r.Evidence...)
	}
	return st, strings.Join(ev, "\n")
}

type reviewCase struct {
	name, id string
	files    map[string]string
	want     check.Status
}

func runReviewCases(t *testing.T, cases []reviewCase) {
	t.Helper()
	for _, c := range cases {
		// The time service check only applies when UDP 123 is reachable.
		empty := procTCP()
		for k, v := range map[string]string{"/proc/net/tcp": empty, "/proc/net/tcp6": empty, "/proc/net/udp6": empty, "/proc/net/udp": strings.Replace(procTCP([2]string{"00000000", "007B"}), " 0A ", " 07 ", 1)} {
			c.files[k] = v
		}
		if got, ev := worst(t, c.id, &sys.Fake{Files: c.files}); got != c.want {
			t.Errorf("%s (%s): got %s, want %s\n%s", c.name, c.id, got, c.want, ev)
		}
	}
}

// One regression case per finding of the 2026-12-09 review.
func TestReviewFixes(t *testing.T) {
	runReviewCases(t, []reviewCase{
		// B1: -u is the run-as user, -U is the UDP port.
		{"memcached -u user is not UDP", "NET-DB-006", map[string]string{"/etc/memcached.conf": "-u memcache\n-l 127.0.0.1\n-U 0\n"}, check.Pass},
		{"memcached -U on", "NET-DB-006", map[string]string{"/etc/memcached.conf": "-u memcache\n-l 127.0.0.1\n-U 11211\n"}, check.Fail},

		// M3: Redis.
		{"redis loopback without auth", "NET-DB-002", map[string]string{"/etc/redis/redis.conf": "bind 127.0.0.1 -::1\nprotected-mode yes\n"}, check.Pass},
		{"redis wide with requirepass", "NET-DB-002", map[string]string{"/etc/redis/redis.conf": "bind 0.0.0.0\nrequirepass lab-made-up-value\n"}, check.Pass},
		{"redis wide, protected mode off", "NET-DB-002", map[string]string{"/etc/redis/redis.conf": "bind 0.0.0.0\nprotected-mode no\n"}, check.Fail},
		{"redis no bind, protected mode off", "NET-DB-002", map[string]string{"/etc/redis/redis.conf": "protected-mode no\n"}, check.Fail},

		// M4: MongoDB, Elasticsearch, PostgreSQL, MySQL.
		{"mongo loopback without auth", "NET-DB-003", map[string]string{"/etc/mongod.conf": "net:\n  port: 27017\n  bindIp: 127.0.0.1\n"}, check.Pass},
		{"mongo wide without auth", "NET-DB-003", map[string]string{"/etc/mongod.conf": "net:\n  bindIpAll: true\n"}, check.Fail},
		{"mongo wide with auth", "NET-DB-003", map[string]string{"/etc/mongod.conf": "net:\n  bindIp: 0.0.0.0\nsecurity:\n  authorization: enabled\n"}, check.Pass},
		{"elasticsearch wide, security off", "NET-DB-007", map[string]string{"/etc/elasticsearch/elasticsearch.yml": "network.host: 0.0.0.0\nxpack.security.enabled: false\n"}, check.Fail},
		{"elasticsearch loopback, security off", "NET-DB-007", map[string]string{"/etc/elasticsearch/elasticsearch.yml": "xpack.security.enabled: false\n"}, check.Pass},
		{"pg listen * with scram", "NET-DB-004", map[string]string{"/etc/postgresql/16/main/postgresql.conf": "listen_addresses = '*'\n", "/etc/postgresql/16/main/pg_hba.conf": "host all all 10.0.0.0/8 scram-sha-256\n"}, check.Pass},
		{"pg network trust", "NET-DB-004", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "hostssl all all 0.0.0.0/0 trust\n"}, check.Fail},
		{"pg loopback trust is not network trust", "NET-DB-004", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "host all all 127.0.0.1/32 trust\n"}, check.Pass},
		{"pg local trust", "NET-DB-024", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "local all all trust\n"}, check.Fail},
		{"pg local peer", "NET-DB-024", map[string]string{"/etc/postgresql/16/main/pg_hba.conf": "local all all peer\nhost all all 127.0.0.1/32 scram-sha-256\n"}, check.Pass},
		{"mysql bind :: in conf.d", "NET-DB-005", map[string]string{"/etc/mysql/conf.d/net.cnf": "[mysqld]\nbind-address = ::\n"}, check.Fail},
		{"mysql client section is ignored", "NET-DB-005", map[string]string{"/etc/mysql/conf.d/net.cnf": "[mysqld]\nbind-address = 127.0.0.1\nlocal_infile = 0\n[client]\nlocal_infile = 1\n"}, check.Pass},

		// M14: Samba.
		{"samba commented guest", "NET-DB-009", map[string]string{"/etc/samba/smb.conf": "[global]\n;   guest ok = yes\n#  server min protocol = NT1\n[homes]\n   browseable = no\n"}, check.Pass},
		{"samba guest share with spacing", "NET-DB-009", map[string]string{"/etc/samba/smb.conf": "[global]\n   map to guest = Bad User\n[pub]\n   Guest OK  =  Yes\n"}, check.Fail},
		{"samba min protocol NT1", "NET-DB-009", map[string]string{"/etc/samba/smb.conf": "[global]\nserver min protocol = NT1\n"}, check.Fail},

		// M1, M2: BIND.
		{"bind recursion limited", "NET-DB-010", map[string]string{"/etc/bind/named.conf.options": "options {\n\trecursion yes;\n\tallow-recursion { localhost; 10.0.0.0/8; };\n};\n"}, check.Pass},
		{"bind recursion any", "NET-DB-010", map[string]string{"/etc/bind/named.conf.options": "options {\n\trecursion yes;\n\tallow-recursion {\n\t\tany;\n\t};\n};\n"}, check.Fail},
		{"bind recursion any commented", "NET-DB-010", map[string]string{"/etc/bind/named.conf.options": "options {\n\t// allow-recursion { any; };\n\trecursion no;\n};\n"}, check.Pass},
		{"bind transfer any, multi-line", "NET-DB-011", map[string]string{"/etc/bind/named.conf.local": "zone \"example.test\" {\n\ttype master;\n\tallow-transfer {\n\t\tany;\n\t};\n};\n"}, check.Fail},
		{"bind transfer to named host", "NET-DB-011", map[string]string{"/etc/bind/named.conf.options": "options {\n\tallow-transfer { 192.0.2.53; };\n};\n"}, check.Pass},
		{"bind transfer any commented", "NET-DB-011", map[string]string{"/etc/bind/named.conf.options": "options {\n\t# allow-transfer { any; };\n\tallow-transfer { none; };\n};\n"}, check.Pass},

		// B4: Postfix.
		{"postfix default relay restrictions", "NET-DB-012", map[string]string{"/etc/postfix/main.cf": "myhostname = mail.example.test\nmynetworks = 127.0.0.0/8 [::1]/128\n"}, check.Pass},
		{"postfix relay permits all", "NET-DB-012", map[string]string{"/etc/postfix/main.cf": "smtpd_relay_restrictions = permit\n"}, check.Fail},
		{"postfix mynetworks everything", "NET-DB-012", map[string]string{"/etc/postfix/main.cf": "mynetworks = 0.0.0.0/0\n"}, check.Fail},
		{"postfix continuation lines", "NET-DB-012", map[string]string{"/etc/postfix/main.cf": "smtpd_relay_restrictions = permit_mynetworks,\n    permit_sasl_authenticated,\n    reject_unauth_destination\n"}, check.Pass},

		// Minor: mail authentication without TLS.
		{"postfix sasl without tls only", "NET-DB-013", map[string]string{"/etc/postfix/main.cf": "smtpd_sasl_auth_enable = yes\n"}, check.Fail},
		{"postfix no sasl", "NET-DB-013", map[string]string{"/etc/postfix/main.cf": "myhostname = mail.example.test\n"}, check.Pass},
		{"dovecot 2.4 cleartext on", "NET-DB-013", map[string]string{"/etc/dovecot/dovecot.conf": "auth_allow_cleartext = yes\n"}, check.Fail},
		{"dovecot 2.4 default", "NET-DB-013", map[string]string{"/etc/dovecot/dovecot.conf": "protocols = imap\n"}, check.Pass},

		// B5: NTP and chrony.
		{"ntp restrict with noquery", "NET-SVC-003", map[string]string{"/etc/ntp.conf": "restrict default kod nomodify notrap nopeer noquery\nrestrict 127.0.0.1\n"}, check.Pass},
		{"ntp restrict without noquery", "NET-SVC-003", map[string]string{"/etc/ntp.conf": "restrict default nomodify\n"}, check.Fail},
		{"ntpsec path", "NET-SVC-003", map[string]string{"/etc/ntpsec/ntp.conf": "restrict default kod nomodify nopeer noquery limited\n"}, check.Pass},
		{"chrony client only", "NET-SVC-003", map[string]string{"/etc/chrony/chrony.conf": "pool 2.debian.pool.ntp.org iburst\nmakestep 1 3\n"}, check.Pass},
		{"chrony command access to all", "NET-SVC-003", map[string]string{"/etc/chrony.conf": "pool pool.ntp.org iburst\nbindcmdaddress 0.0.0.0\ncmdallow all\n"}, check.Fail},

		// Minor: exports.d.
		{"exports.d weak option", "NET-DB-008", map[string]string{"/etc/exports.d/data.exports": "/srv/data *(rw,no_root_squash)\n"}, check.Fail},
		{"exports to a named network", "NET-DB-008", map[string]string{"/etc/exports": "/srv/data 10.0.0.0/24(rw,sync,root_squash)\n"}, check.Pass},

		// Minor: commented dnssec lines are not settings.
		{"dnssec no in a comment", "NET-DNS-002", map[string]string{"/etc/bind/named.conf.options": "options {\n\t// dnssec-validation no;\n\tdnssec-validation auto;\n};\n"}, check.Pass},
		{"dnssec no", "NET-DNS-002", map[string]string{"/etc/bind/named.conf.options": "options {\n\tdnssec-validation no;\n};\n"}, check.Fail},

		// Minor: Jupyter JSON configuration.
		{"jupyter json empty token", "NET-AI-002", map[string]string{"/etc/jupyter/jupyter_server_config.json": `{"ServerApp": {"token": "", "password": ""}}`}, check.Fail},
		{"jupyter json with password", "NET-AI-002", map[string]string{"/etc/jupyter/jupyter_server_config.json": `{"ServerApp": {"ip": "127.0.0.1"}}`}, check.Pass},
	})
}

// Stock configuration files as the packages ship them must never fail.
func TestStockConfigsDoNotFail(t *testing.T) {
	stock := []reviewCase{
		{"Debian memcached", "NET-DB-006", map[string]string{"/etc/memcached.conf": "# memcached default config file\n-d\nlogfile /var/log/memcached.log\n-m 64\n-p 11211\n-u memcache\n-l 127.0.0.1\n-l ::1\n# -c 1024\n-P /var/run/memcached/memcached.pid\n"}, check.Pass},
		{"RHEL memcached", "NET-DB-006", map[string]string{"/etc/sysconfig/memcached": "PORT=\"11211\"\nUSER=\"memcached\"\nMAXCONN=\"1024\"\nCACHESIZE=\"64\"\nOPTIONS=\"-l 127.0.0.1,::1\"\n"}, check.Pass},
		{"postfix main.cf relay", "NET-DB-012", map[string]string{"/etc/postfix/main.cf": stockPostfix}, check.Pass},
		{"postfix main.cf mail auth", "NET-DB-013", map[string]string{"/etc/postfix/main.cf": stockPostfix}, check.Pass},
		{"smb.conf", "NET-DB-009", map[string]string{"/etc/samba/smb.conf": stockSamba}, check.Pass},
		{"Debian named.conf.options recursion", "NET-DB-010", map[string]string{"/etc/bind/named.conf.options": stockBindDebian}, check.Pass},
		{"Debian named.conf.options transfer", "NET-DB-011", map[string]string{"/etc/bind/named.conf.options": stockBindDebian}, check.Pass},
		{"Debian named.conf.options dnssec", "NET-DNS-002", map[string]string{"/etc/bind/named.conf.options": stockBindDebian}, check.Pass},
		{"RHEL named.conf recursion", "NET-DB-010", map[string]string{"/etc/named.conf": stockBindRHEL}, check.Pass},
		{"RHEL named.conf transfer", "NET-DB-011", map[string]string{"/etc/named.conf": stockBindRHEL}, check.Pass},
		{"Debian chrony.conf", "NET-SVC-003", map[string]string{"/etc/chrony/chrony.conf": "confdir /etc/chrony/conf.d\npool 2.debian.pool.ntp.org iburst\nsourcedir /run/chrony-dhcp\nsourcedir /etc/chrony/sources.d\nkeyfile /etc/chrony/chrony.keys\ndriftfile /var/lib/chrony/chrony.drift\nntsdumpdir /var/lib/chrony\nlogdir /var/log/chrony\nmaxupdateskew 100.0\nrtcsync\nmakestep 1 3\nleapsectz right/UTC\n"}, check.Pass},
		{"RHEL chrony.conf", "NET-SVC-003", map[string]string{"/etc/chrony.conf": "pool 2.rhel.pool.ntp.org iburst\nsourcedir /run/chrony-dhcp\ndriftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\n#allow 192.168.0.0/16\n#local stratum 10\nkeyfile /etc/chrony.keys\nntsdumpdir /var/lib/chrony\nleapsectz right/UTC\nlogdir /var/log/chrony\n"}, check.Pass},
		{"redis 7", "NET-DB-002", map[string]string{"/etc/redis/redis.conf": "bind 127.0.0.1 -::1\nprotected-mode yes\nport 6379\ntcp-backlog 511\ntimeout 0\ntcp-keepalive 300\ndaemonize yes\n# requirepass foobared\n# aclfile /etc/redis/users.acl\n"}, check.Pass},
		{"mongod.conf", "NET-DB-003", map[string]string{"/etc/mongod.conf": "storage:\n  dbPath: /var/lib/mongodb\nsystemLog:\n  destination: file\n  logAppend: true\n  path: /var/log/mongodb/mongod.log\nnet:\n  port: 27017\n  bindIp: 127.0.0.1\nprocessManagement:\n  timeZoneInfo: /usr/share/zoneinfo\n#security:\n#replication:\n"}, check.Pass},
		{"elasticsearch 8", "NET-DB-007", map[string]string{"/etc/elasticsearch/elasticsearch.yml": "path.data: /var/lib/elasticsearch\npath.logs: /var/log/elasticsearch\n#network.host: 192.168.0.1\n#http.port: 9200\nxpack.security.enabled: true\nxpack.security.enrollment.enabled: true\nxpack.security.http.ssl:\n  enabled: true\n  keystore.path: certs/http.p12\nxpack.security.transport.ssl:\n  enabled: true\n  verification_mode: certificate\ncluster.initial_master_nodes: [\"node-1\"]\nhttp.host: 0.0.0.0\n"}, check.Pass},
	}
	for _, c := range stock {
		got, ev := worst(t, c.id, &sys.Fake{Files: c.files})
		if got == check.Fail || got == check.Error {
			t.Errorf("stock %s (%s): got %s\n%s", c.name, c.id, got, ev)
		}
	}
}

const stockPostfix = "smtpd_banner = $myhostname ESMTP $mail_name (Debian/GNU)\nbiff = no\nappend_dot_mydomain = no\nreadme_directory = no\ncompatibility_level = 3.6\nsmtpd_tls_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem\nsmtpd_tls_key_file=/etc/ssl/private/ssl-cert-snakeoil.key\nsmtpd_tls_security_level=may\nsmtp_tls_CApath=/etc/ssl/certs\nsmtp_tls_security_level=may\nsmtp_tls_session_cache_database = btree:${data_directory}/smtp_scache\nsmtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination\nmyhostname = host.example.test\nalias_maps = hash:/etc/aliases\nalias_database = hash:/etc/aliases\nmyorigin = /etc/mailname\nmydestination = $myhostname, localhost\nrelayhost =\nmynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128\nmailbox_size_limit = 0\nrecipient_delimiter = +\ninet_interfaces = all\ninet_protocols = all\n"

const stockSamba = "[global]\n   workgroup = WORKGROUP\n   log file = /var/log/samba/log.%m\n   max log size = 1000\n   logging = file\n   panic action = /usr/share/samba/panic-action %d\n   server role = standalone server\n   obey pam restrictions = yes\n   unix password sync = yes\n   passwd program = /usr/bin/passwd %u\n   pam password change = yes\n   map to guest = bad user\n   usershare allow guests = yes\n[homes]\n   comment = Home Directories\n   browseable = no\n   read only = yes\n   create mask = 0700\n   directory mask = 0700\n   valid users = %S\n;[netlogon]\n;   guest ok = yes\n;   read only = yes\n[printers]\n   comment = All Printers\n   browseable = no\n   path = /var/tmp\n   printable = yes\n   guest ok = no\n   read only = yes\n   create mask = 0700\n[print$]\n   comment = Printer Drivers\n   path = /var/lib/samba/printers\n   browseable = yes\n   read only = yes\n   guest ok = no\n"

const stockBindDebian = "options {\n\tdirectory \"/var/cache/bind\";\n\n\t// If there is a firewall between you and nameservers you want\n\t// to talk to, you may need to fix the firewall to allow multiple\n\t// ports to talk.\n\n\t// forwarders {\n\t// \t0.0.0.0;\n\t// };\n\n\tdnssec-validation auto;\n\n\tlisten-on-v6 { any; };\n};\n"

const stockBindRHEL = "options {\n\tlisten-on port 53 { 127.0.0.1; };\n\tlisten-on-v6 port 53 { ::1; };\n\tdirectory \t\"/var/named\";\n\tdump-file \t\"/var/named/data/cache_dump.db\";\n\tallow-query     { localhost; };\n\n\t/*\n\t - If you are building a RECURSIVE (caching) DNS server, you need to enable\n\t   recursion.\n\t - If your recursive DNS server has a public IP address, you MUST enable access\n\t   control to limit queries to your legitimate users.\n\t*/\n\trecursion yes;\n\n\tdnssec-validation yes;\n\n\tmanaged-keys-directory \"/var/named/dynamic\";\n\tpid-file \"/run/named/named.pid\";\n\tsession-keyfile \"/run/named/session.key\";\n\tinclude \"/etc/crypto-policies/back-ends/bind.config\";\n};\n\nlogging {\n        channel default_debug {\n                file \"data/named.run\";\n                severity dynamic;\n        };\n};\n\nzone \".\" IN {\n\ttype hint;\n\tfile \"named.ca\";\n};\n"

// M7 and NET-TLS-007: reachability and TLS 1.3.
func TestTLSReviewChecks(t *testing.T) {
	socks := fakeSockets(procTCP([2]string{"00000000", "01BB"}))
	if got, ev := worst(t, "NET-TLS-004", socks); got != check.Incomplete {
		t.Errorf("dead TLS port must be incomplete for NET-TLS-004, got %s\n%s", got, ev)
	}
	if got, ev := worst(t, "NET-TLS-007", socks); got != check.Incomplete {
		t.Errorf("dead TLS port must be incomplete for NET-TLS-007, got %s\n%s", got, ev)
	}
	for _, c := range []struct {
		v    uint16
		want check.Status
	}{{tls.VersionTLS13, check.Pass}, {tls.VersionTLS12, check.Fail}} {
		f := fakeSockets(procTCP([2]string{"00000000", "01BB"}))
		f.TLSResp = map[string]sys.TLSInfo{"443/localhost/1.3": {Version: c.v}}
		if got, ev := worst(t, "NET-TLS-007", f); got != c.want {
			t.Errorf("NET-TLS-007 version %x: got %s, want %s\n%s", c.v, got, c.want, ev)
		}
	}
	// A weak ECDSA suite is now among the suites offered.
	f := fakeSockets(procTCP([2]string{"00000000", "01BB"}))
	f.TLSResp = map[string]sys.TLSInfo{"443/localhost/1.3": {Version: tls.VersionTLS13}, "443/localhost/1.2": {Version: tls.VersionTLS12}}
	f.TLSCipherResp = map[string]sys.TLSInfo{"443/localhost/49161": {Version: tls.VersionTLS12, Cipher: tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}}
	if got, ev := worst(t, "NET-TLS-004", f); got != check.Fail {
		t.Errorf("weak ECDSA suite: got %s, want fail\n%s", got, ev)
	}
}
