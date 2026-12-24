package host

import (
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
)

func TestSudoCommandLimits(t *testing.T) {
	for _, tc := range []struct {
		name, sudoers string
		want          check.Status
		evidence      string
	}{
		{"administrators with ALL are not reported here", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL) NOPASSWD: ALL", check.Pass, ""},
		{"fixed command and arguments", "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop.service", check.Pass, ""},
		{"an ordinary program with open arguments", "deploy ALL=(root) /usr/local/bin/shop-status", check.Pass, ""},
		{"editor, even with a fixed file", "deploy ALL=(root) /usr/bin/vim.basic /etc/app.conf", check.Fail, "editor"},
		{"sudoedit is the right way", "deploy ALL=(root) sudoedit /etc/app.conf", check.Pass, ""},
		{"pager", "deploy ALL=(root) /usr/bin/less /var/log/syslog", check.Fail, "shell"},
		{"pager with NOEXEC", "deploy ALL=(root) NOEXEC: /usr/bin/less /var/log/syslog", check.Pass, ""},
		{"NOEXEC carries on to the next command, EXEC ends it", "deploy ALL=(root) NOEXEC: /usr/bin/id, EXEC: /usr/bin/man", check.Fail, "man"},
		{"versioned interpreter without arguments named", "deploy ALL=(root) /usr/bin/python3.12", check.Fail, "python"},
		{"interpreter with a fixed script", "deploy ALL=(root) /usr/bin/python3 /opt/tools/report.py", check.Pass, ""},
		{"no arguments allowed, but it is a shell", `deploy ALL=(root) /bin/bash ""`, check.Fail, "prompt"},
		{"no arguments allowed on a tool that needs them", `deploy ALL=(root) /usr/bin/find ""`, check.Pass, ""},
		{"wildcard in arguments", "deploy ALL=(root) /usr/bin/cat /var/log/*", check.Fail, "wildcard"},
		{"whole folder", "deploy ALL=(root) /opt/tools/", check.Fail, "folder"},
		{"exclusion list", "deploy ALL=(ALL) ALL, !/bin/su, !/bin/bash", check.Fail, "except"},
		{"exclusions through an alias", "Cmnd_Alias SHELLS = /bin/sh, /bin/bash\ndeploy ALL=(ALL) ALL, !SHELLS", check.Fail, "/bin/bash"},
		{"command alias", "Cmnd_Alias EDIT = /usr/bin/nano /etc/hosts : OTHER = /usr/bin/id\nUser_Alias OPS = alice, bob\nOPS ALL = EDIT", check.Fail, "bob"},
		{"runs as another user, not root", "deploy ALL=(www-data) /usr/bin/vim", check.Pass, ""},
		{"run-as alias that holds root", "Runas_Alias DB = postgres, root\ndeploy ALL=(DB) /usr/bin/vim", check.Fail, "vim"},
		{"everybody but root", "deploy ALL=(ALL, !root) /usr/bin/vim", check.Pass, ""},
		{"service account with everything", "www-data ALL=(ALL) ALL", check.Fail, "service account"},
		{"user who already has everything", "deploy ALL=(ALL) ALL\ndeploy ALL=(ALL) NOPASSWD: /usr/bin/apt", check.Pass, ""},
		{"SETENV on a limited command", "deploy ALL=(root) SETENV: /usr/bin/systemctl restart shop.service", check.Fail, "SETENV"},
		{"several users and a second host list", "alice, bob WEB = /usr/bin/id : DB = /usr/bin/docker", check.Fail, "alice"},
		{"digest before the path", "deploy ALL=(root) sha224:abc= /usr/bin/id", check.Pass, ""},
		{"escaped comma stays in the argument", `deploy ALL=(root) /usr/bin/mount -o ro\,nosuid /dev/sdb1 /mnt`, check.Pass, ""},
		{"spaces around the colon of the run-as list", "deploy ALL=(ALL : ALL) /usr/bin/vim", check.Fail, "vim"},
		{"service account with spaces in the run-as list", "www-data ALL=(ALL : ALL) NOPASSWD: ALL", check.Fail, "service account"},
		{"space before the colon of a tag", "deploy ALL=(root) NOPASSWD : /usr/bin/vim", check.Fail, "vim"},
		{"tab before the arguments", "deploy ALL=(root) /usr/bin/vim\t/etc/hosts", check.Fail, "vim"},
		{"service account by number", "#33 ALL=(ALL) NOPASSWD: ALL", check.Fail, "service account"},
		{"exclusion on a later line", "deploy ALL=(ALL) ALL\ndeploy ALL=(ALL) !/usr/bin/su", check.Fail, "except"},
		{"ALL after the exclusion takes it back", "deploy ALL=(ALL) !/usr/bin/su\ndeploy ALL=(ALL) ALL", check.Pass, ""},
		{"SUSE package manager", "deploy ALL=(root) /usr/bin/zypper", check.Fail, "zypper"},
		{"Alpine package manager with a wildcard", "deploy ALL=(root) /sbin/apk add *", check.Fail, "apk"},
		{"prints any file", "deploy ALL=(root) /usr/bin/cat", check.Fail, "print any file"},
		{"prints one file", "deploy ALL=(root) /usr/bin/cat /var/log/syslog", check.Pass, ""},
		{"console with a fixed statement", `deploy ALL=(root) /usr/bin/mysql -e "FLUSH HOSTS"`, check.Pass, ""},
		{"console with a fixed database", "deploy ALL=(root) /usr/bin/mysql shop", check.Fail, "prompt"},
		{"a bracket stands for one character", "deploy ALL=(root) /usr/bin/systemctl restart getty@tty[0-9]", check.Pass, ""},
		{"regular expression is not judged", "deploy ALL=(root) ^/usr/bin/(vim|less)$", check.Incomplete, "vim"},
		{"regular expression in the arguments", "deploy ALL=(root) /usr/bin/cat ^/var/log/.*$", check.Incomplete, "cat"},
		{"second spec right after a path", "deploy WEB=/usr/bin/id:DB=/usr/bin/docker", check.Fail, "docker"},
		{"options before the command", "deploy ALL=(root) CWD=/srv TIMEOUT=5m /usr/bin/id", check.Pass, ""},
	} {
		f := hygieneFake()
		f.Files["/etc/sudoers"] = tc.sudoers + "\n"
		f.Files["/etc/passwd"] = "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n"
		got := run(t, "HOST-SUDO-004", f)
		if got.Status != tc.want || !strings.Contains(strings.Join(got.Evidence, "\n"), tc.evidence) {
			t.Errorf("%s: got %s %q, want %s with %q", tc.name, got.Status, got.Evidence, tc.want, tc.evidence)
		}
	}
}

func FuzzSudoRules(f *testing.F) {
	f.Add("deploy ALL=(root) NOPASSWD: /usr/bin/vim, !/bin/su : DB = ALL")
	f.Add("Cmnd_Alias A = B : B = A\nx ALL = A")
	f.Fuzz(func(_ *testing.T, text string) {
		var v sudoersView
		for _, l := range strings.Split(text, "\n") {
			v.Lines = append(v.Lines, sudoLine{File: "f", Text: strings.TrimSpace(l)})
		}
		sudoRuleWeaknesses(v.sudoRules(), nil)
	})
}
