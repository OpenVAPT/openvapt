package lab

import (
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// Fixtures for the host and firewall checks of 2026-12-23. The file name
// sorts last, so these run after the others and may add to their files.

const ctrConfigDir = "/var/lib/docker/containers/" + ctrID

func init() { Register(hostGap2Vulnerable, hostGap2Hardened) }

func hostGap2Vulnerable(f *sys.Fake) {
	// HOST-SUDO-004: limits that are none.
	f.Files["/etc/sudoers.d/90-deploy"] += "Cmnd_Alias SHELLS = /bin/sh, /bin/bash\nbackup ALL=(root) /usr/bin/vim /etc/app/db.conf, /usr/bin/find\nsupport ALL=(ALL) ALL, !SHELLS\n"

	// HOST-USR-011 and HOST-USR-012: a member of disk, an account in root's
	// group and a password that was changed in 2099.
	f.Files["/etc/group"] += "disk:x:6:deploy,legacy\nlxd:x:110:deploy,legacy\n"
	f.Files["/etc/passwd"] += "legacy:x:1005:0::/home/legacy:/usr/sbin/nologin\n"
	f.Files["/etc/shadow"] += "legacy:!:47482:0:99999:7:::\n"

	// HOST-CTR-016: the database password is in the environment.
	f.Files[ctrConfigDir+"/config.v2.json"] = `{"Name": "/shop-db", "Config": {"User": "", "Env": ["PATH=/usr/bin", "MYSQL_ROOT_PASSWORD=hunter2", "DATABASE_URL=mysql://shop:hunter2@db/shop"]}}`

	// HOST-SSH-018 (HOST-SSH-017 fails because no list is set).
	appendSSHD(f, "requiredrsasize 1024\n")

	// HOST-LOG-005: rsyslog takes messages from anyone on UDP 514.
	f.Files["/etc/rsyslog.conf"] += "module(load=\"imudp\")\ninput(type=\"imudp\" port=\"514\")\n"
	f.Files["/proc/net/udp"] += "   9: 00000000:0202 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 20009\n"

	// HOST-FS-025: a share that may bring setuid programs.
	f.Files["/proc/mounts"] += "files.example.test:/export /mnt/share nfs4 rw,relatime,vers=4.2 0 0\n"

	// HOST-PKG-007: old package lists are accepted.
	f.Files["/etc/apt/apt.conf.d/99-lab"] = "Acquire::Check-Valid-Until \"false\";\n"

	// NET-FW-007: two services that both replace the rules at boot.
	f.Commands["systemctl is-enabled firewalld"] = "enabled"
	f.Commands["systemctl is-enabled nftables"] = "enabled"
}

func hostGap2Hardened(f *sys.Fake) {
	f.Files["/etc/sudoers.d/20-deploy"] = "deploy ALL=(root) /usr/bin/systemctl restart shop.service\n"
	f.Infos["/etc/sudoers.d/20-deploy"] = sys.FileInfo{Path: "/etc/sudoers.d/20-deploy", Mode: 0o440}

	f.Files["/etc/group"] += "disk:x:6:\nshadow:x:42:\n"

	f.Files[ctrConfigDir+"/config.v2.json"] = `{"Name": "/shop-db", "Config": {"User": "1000:1000", "Env": ["PATH=/usr/bin", "MYSQL_ROOT_PASSWORD_FILE=/run/secrets/db_root"]}}`

	appendSSHD(f, "allowgroups sshusers\nrequiredrsasize 3072\n")

	f.Files["/proc/mounts"] += "files.example.test:/export /mnt/share nfs4 rw,nosuid,nodev,noexec,relatime,vers=4.2 0 0\n"

	f.Files["/etc/audit/rules.d/70-lab-policy.rules"] = "-w /etc/apparmor.d/ -p wa -k MAC-policy\n" + strings.Join([]string{
		"-a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng",
		"-a always,exit -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng",
		"-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset -k usermod",
	}, "\n") + "\n"

	f.Commands["systemctl is-enabled ufw"] = "enabled"
	f.Commands["systemctl is-enabled firewalld"] = "disabled"
	f.Commands["systemctl is-enabled nftables"] = "disabled"
}
