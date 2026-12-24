package host

import (
	"reflect"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// gap2Case is one simulated file set and the verdict it must give.
type gap2Case struct {
	name, id string
	files    map[string]string
	want     check.Status
	evidence string
}

func TestHostGap2Verdicts(t *testing.T) {
	const passwd = "root:x:0:0::/root:/bin/bash\nsync:x:5:0::/sbin:/bin/sync\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n"
	const group = "root:x:0:\ndeploy:x:1000:\n"
	const shadow = "root:!:19000:0:99999:7:::\ndeploy:!:19000:0:99999:7:::\n"
	udp514 := "  sl  local_address rem_address   st\n   0: %ADDR%:0202 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1\n"
	proc := func(addr string) map[string]string {
		return map[string]string{"/proc/net/tcp": "h\n", "/proc/net/udp": strings.ReplaceAll(udp514, "%ADDR%", addr)}
	}
	tcp514 := map[string]string{"/proc/net/udp": "h\n", "/proc/net/tcp": "  sl  local_address rem_address   st\n   0: 00000000:0202 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"}
	with := func(base map[string]string, kv ...string) map[string]string {
		out := map[string]string{}
		for k, v := range base {
			out[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return out
	}
	accounts := map[string]string{"/etc/passwd": passwd, "/etc/group": group, "/etc/shadow": shadow}
	for _, tc := range []gap2Case{
		{"no member", "HOST-USR-011", with(accounts, "/etc/group", group+"disk:x:6:\n"), check.Pass, ""},
		{"member of disk", "HOST-USR-011", with(accounts, "/etc/group", group+"disk:x:6:deploy\n"), check.Fail, "deploy"},
		{"Alpine ships root in disk", "HOST-USR-011", with(accounts, "/etc/group", group+"disk:x:6:root\n"), check.Pass, ""},
		{"already has everything without a password", "HOST-USR-011", with(accounts, "/etc/group", group+"lxd:x:6:deploy\n", "/etc/sudoers", "deploy ALL=(ALL) NOPASSWD:ALL\n"), check.Pass, ""},
		{"sudo asks for a password, the group does not", "HOST-USR-011", with(accounts, "/etc/group", group+"lxd:x:6:deploy\n", "/etc/sudoers", "deploy ALL=(ALL) ALL\n"), check.Fail, "deploy"},
		{"sudo as everybody but root is not root already", "HOST-USR-011", with(accounts, "/etc/group", group+"lxd:x:6:deploy\n", "/etc/sudoers", "deploy ALL=(ALL, !root) NOPASSWD:ALL\n"), check.Fail, "deploy"},
		{"primary group lxd", "HOST-USR-011", with(accounts, "/etc/group", "root:x:0:\nlxd:x:1000:\n"), check.Fail, "deploy"},
		{"sudo group is not reported", "HOST-USR-011", with(accounts, "/etc/group", group+"sudo:x:27:deploy\n"), check.Pass, ""},
		{"group file missing", "HOST-USR-011", nil, check.Skip, ""},

		{"accounts in order, sync has group 0", "HOST-USR-012", accounts, check.Pass, ""},
		{"ordinary account with group 0", "HOST-USR-012", with(accounts, "/etc/passwd", passwd+"x:x:1001:0::/:/bin/sh\n"), check.Fail, "x: main group is root's"},
		{"missing main group", "HOST-USR-012", with(accounts, "/etc/passwd", passwd+"x:x:1001:4242::/:/bin/sh\n"), check.Fail, "4242"},
		{"missing group with a directory service", "HOST-USR-012", with(accounts, "/etc/passwd", passwd+"x:x:1001:4242::/:/bin/sh\n", "/etc/nsswitch.conf", "group: files sss\n"), check.Pass, ""},
		{"missing group, systemd groups are local", "HOST-USR-012", with(accounts, "/etc/passwd", passwd+"x:x:1001:4242::/:/bin/sh\n", "/etc/nsswitch.conf", "passwd: files sss\ngroup: files [SUCCESS=merge] systemd\n"), check.Fail, "4242"},
		{"password changed in the future", "HOST-USR-012", with(accounts, "/etc/shadow", "deploy:!:60000:0:99999:7:::\n"), check.Fail, "2134"},
		{"shadow not readable", "HOST-USR-012", map[string]string{"/etc/passwd": passwd, "/etc/group": group}, check.Incomplete, ""},

		{"nullok on the auth line", "HOST-PAM-010", map[string]string{"/etc/pam.d/common-auth": "auth\t[success=1 default=ignore]\tpam_unix.so nullok\n"}, check.Fail, "nullok"},
		{"nullok only on a password line", "HOST-PAM-010", map[string]string{"/etc/pam.d/system-auth": "auth required pam_unix.so\npassword sufficient pam_unix.so nullok\n"}, check.Pass, ""},
		{"nullok_secure of older Debian", "HOST-PAM-010", map[string]string{"/etc/pam.d/common-auth": "auth required pam_unix.so nullok_secure\n"}, check.Fail, "nullok_secure"},
		{"Alpine", "HOST-PAM-010", map[string]string{"/etc/pam.d/base-auth": "auth required pam_unix.so nullok\n"}, check.Fail, "nullok"},
		{"Alpine without nullok", "HOST-PAM-010", map[string]string{"/etc/pam.d/base-auth": "auth required pam_unix.so\n"}, check.Pass, ""},
		{"commented out", "HOST-PAM-010", map[string]string{"/etc/pam.d/common-auth": "# auth required pam_unix.so nullok\nauth required pam_unix.so\n"}, check.Pass, ""},
		{"no PAM", "HOST-PAM-010", nil, check.Skip, ""},

		{"rsyslog UDP open to all", "HOST-LOG-005", with(proc("00000000"), "/etc/rsyslog.conf", "module(load=\"imudp\")\ninput(type=\"imudp\"\n  port=\"514\")\n"), check.Fail, "514"},
		{"legacy directive", "HOST-LOG-005", with(proc("00000000"), "/etc/rsyslog.d/x.conf", "$ModLoad imudp\n$UDPServerRun 514\n"), check.Fail, "514"},
		{"loopback only", "HOST-LOG-005", with(proc("0100007F"), "/etc/rsyslog.conf", "input(type=\"imudp\" address=\"127.0.0.1\" port=\"514\")\n"), check.Pass, ""},
		{"commented out", "HOST-LOG-005", with(proc("00000000"), "/etc/rsyslog.conf", "#input(type=\"imudp\" port=\"514\")\n"), check.Pass, ""},
		{"certificates do not cover UDP", "HOST-LOG-005", with(proc("00000000"), "/etc/rsyslog.conf", "module(load=\"imtcp\" StreamDriver.AuthMode=\"x509/name\")\ninput(type=\"imudp\" port=\"514\")\n"), check.Fail, "514"},
		{"certificates for forwarding do not cover inputs", "HOST-LOG-005", with(tcp514, "/etc/rsyslog.conf", "module(load=\"imtcp\")\ninput(type=\"imtcp\" port=\"514\")\naction(type=\"omfwd\" target=\"x\" StreamDriverMode=\"1\" StreamDriverAuthMode=\"x509/name\")\n"), check.Fail, "514"},
		{"certificates without TLS mode do nothing", "HOST-LOG-005", with(tcp514, "/etc/rsyslog.conf", "module(load=\"imtcp\" StreamDriver.AuthMode=\"x509/name\")\ninput(type=\"imtcp\" port=\"514\")\n"), check.Fail, "514"},
		{"verified certificates", "HOST-LOG-005", with(tcp514, "/etc/rsyslog.conf", "module(load=\"imtcp\" StreamDriver.Mode=\"1\" StreamDriver.AuthMode=\"x509/name\")\ninput(type=\"imtcp\" port=\"514\")\n"), check.Pass, ""},
		{"list of ports", "HOST-LOG-005", with(tcp514, "/etc/rsyslog.conf", "input(type=\"imtcp\" port=[\"10514\", \"514\"])\n"), check.Fail, "514"},
		{"syslog-ng: TLS on one driver does not cover the other", "HOST-LOG-005", with(tcp514, "/etc/syslog-ng/syslog-ng.conf", "source s_net {\n  tcp(port(514));\n  network(transport(\"tls\") port(6514) tls(peer-verify(required-trusted)));\n};\n"), check.Fail, "514"},
		{"syslog-ng: TLS with verified senders", "HOST-LOG-005", with(tcp514, "/etc/syslog-ng/syslog-ng.conf", "source s_net {\n  network(transport(\"tls\") port(514) tls(key-file(\"k\") cert-file(\"c\")));\n};\n"), check.Pass, ""},
		{"both daemons, one is open", "HOST-LOG-005", with(tcp514, "/etc/syslog-ng/syslog-ng.conf", "source s_net {\n  network(transport(\"tls\") port(514) tls(key-file(\"k\")));\n};\n", "/etc/rsyslog.conf", "input(type=\"imptcp\" port=\"514\")\n"), check.Fail, "514"},
		{"syslog-ng network source", "HOST-LOG-005", with(proc("00000000"), "/etc/syslog-ng/syslog-ng.conf", "source s_net {\n  udp(ip(0.0.0.0));\n};\n"), check.Fail, "514"},
		{"configured but sockets unreadable", "HOST-LOG-005", map[string]string{"/etc/rsyslog.conf": "input(type=\"imudp\" port=\"514\")\n"}, check.Incomplete, ""},
		{"no syslog daemon", "HOST-LOG-005", proc("00000000"), check.Skip, ""},

		{"share without options", "HOST-FS-025", map[string]string{"/proc/mounts": "srv:/x /mnt/x nfs4 rw,nodev 0 0\n"}, check.Fail, "nosuid"},
		{"share with options", "HOST-FS-025", map[string]string{"/proc/mounts": "//srv/x /mnt/x cifs rw,nosuid,nodev 0 0\n"}, check.Pass, ""},
		{"network root file system", "HOST-FS-025", map[string]string{"/proc/mounts": "srv:/root / nfs4 rw 0 0\n"}, check.Skip, ""},
		{"Kubernetes volume", "HOST-FS-025", map[string]string{"/proc/mounts": "srv:/x /var/lib/kubelet/pods/1/v nfs4 rw 0 0\n"}, check.Skip, ""},
		{"local disks only", "HOST-FS-025", map[string]string{"/proc/mounts": "/dev/sda1 / ext4 rw 0 0\n"}, check.Skip, ""},
		{"mount table unreadable", "HOST-FS-025", nil, check.Incomplete, ""},

		{"apt date check off", "HOST-PKG-007", map[string]string{"/etc/apt/apt.conf.d/10x": "Acquire::Check-Valid-Until \"false\";\n"}, check.Fail, "Check-Valid-Until"},
		{"apt date check off in a block", "HOST-PKG-007", map[string]string{"/etc/apt/apt.conf.d/10x": "Acquire {\n  Check-Date no;\n};\n"}, check.Fail, "Check-Date"},
		{"apt comment and safe value", "HOST-PKG-007", map[string]string{"/etc/apt/apt.conf.d/10x": "// Acquire::Check-Valid-Until \"false\";\nAcquire::Check-Date \"true\";\nAPT::Get::AllowWeakRepositories \"false\";\n"}, check.Pass, ""},
		{"apt block comment", "HOST-PKG-007", map[string]string{"/etc/apt/apt.conf.d/10x": "/* old:\nAcquire::Check-Valid-Until \"false\";\n*/\nAcquire::Retries \"3\";\n"}, check.Pass, ""},
		{"apt word disable", "HOST-PKG-007", map[string]string{"/etc/apt/apt.conf.d/10x": "Acquire::https::Verify-Peer \"disable\";\n"}, check.Fail, "Verify-Peer"},
		{"second option in a source line", "HOST-PKG-007", map[string]string{"/etc/apt/sources.list": "deb [check-valid-until=yes check-date=no] http://x/ a main\n"}, check.Fail, "check-date=no"},
		{"per-source option", "HOST-PKG-007", map[string]string{"/etc/apt/sources.list": "deb [check-valid-until=no] http://snapshot.debian.org/archive x main\n"}, check.Fail, "check-valid-until"},
		{"deb822 option", "HOST-PKG-007", map[string]string{"/etc/apt/sources.list.d/a.sources": "Types: deb\nURIs: http://x/\nCheck-Valid-Until: no\n"}, check.Fail, "check-valid-until"},
		{"dnf TLS check off", "HOST-PKG-007", map[string]string{"/etc/yum.repos.d/a.repo": "[a]\nbaseurl=https://x/\nsslverify = 0\n"}, check.Fail, "sslverify"},
		{"dnf TLS check off in a repository that is off", "HOST-PKG-007", map[string]string{"/etc/yum.repos.d/a.repo": "[a]\nsslverify=0\nenabled=0\n[b]\nenabled=1\n"}, check.Pass, ""},
		{"dnf TLS check on", "HOST-PKG-007", map[string]string{"/etc/yum.repos.d/a.repo": "[a]\nbaseurl=https://x/\nsslverify=1\n"}, check.Pass, ""},
	} {
		f := hygieneFake()
		for k, v := range tc.files {
			f.Files[k] = v
		}
		got := run(t, tc.id, f)
		if got.Status != tc.want || !strings.Contains(strings.Join(got.Evidence, "\n"), tc.evidence) {
			t.Errorf("%s, %s: got %s %s %q, want %s with %q", tc.id, tc.name, got.Status, got.Message, got.Evidence, tc.want, tc.evidence)
		}
	}
}

func TestSecretEnvNames(t *testing.T) {
	got := secretEnvNames([]string{"PATH=/bin", "PWD=/srv", "DB_PASSWORD=hunter2", "DB_PASSWORD_FILE=/run/secrets/db", "MYSQL_ALLOW_EMPTY_PASSWORD=yes",
		"GPG_KEY=A035C8C19219BA821ECEA86B64E628F8D684696D", "API_KEY=", "apikey=abc", "REDIS_URL=redis://:hunter2@cache:6379/0", "PGPASSWORD=x", "MYSQL_PWD=x", "GOOGLE_APPLICATION_CREDENTIALS=/run/secrets/key.json", "TLS_PRIVATE_KEY=/etc/ssl/tls.key", "SITE_URL=https://shop.example.test/", "TOKEN_TTL=3600"})
	want := []string{"DB_PASSWORD", "apikey", "REDIS_URL (an address with a password in it)", "PGPASSWORD", "MYSQL_PWD"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, status := range []struct {
		cfg  string
		want check.Status
	}{{`{"Config": {"Env": ["DB_PASSWORD=hunter2"]}}`, check.Fail}, {`{"Config": {"Env": ["PATH=/bin"]}}`, check.Pass}, {`not json`, check.Incomplete}} {
		r := run(t, "HOST-CTR-016", dockerFake("{}", "{}", status.cfg))
		if r.Status != status.want || strings.Contains(strings.Join(r.Evidence, " "), "hunter2") {
			t.Errorf("%s: got %s %q, want %s and no value", status.cfg, r.Status, r.Evidence, status.want)
		}
	}
}

func TestSSHAccessSettings(t *testing.T) {
	sshd := func(extra string) *sys.Fake {
		return &sys.Fake{Commands: map[string]string{"sshd -T": "permitrootlogin no\n" + extra}}
	}
	for _, tc := range []struct {
		id, extra string
		want      check.Status
	}{
		{"HOST-SSH-017", "", check.Fail},
		{"HOST-SSH-017", "allowgroups sshusers\n", check.Pass},
		{"HOST-SSH-018", "", check.Skip},
		{"HOST-SSH-018", "requiredrsasize 1024\n", check.Fail},
		{"HOST-SSH-018", "requiredrsasize 2048\n", check.Pass},
	} {
		if got := run(t, tc.id, sshd(tc.extra)); got.Status != tc.want {
			t.Errorf("%s with %q: got %s, want %s", tc.id, tc.extra, got.Status, tc.want)
		}
	}
}
