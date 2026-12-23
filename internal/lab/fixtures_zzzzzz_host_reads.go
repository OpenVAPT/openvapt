package lab

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io/fs"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// Fixtures for the reads added on 2026-12-23: running programs, credential
// files in home folders, file capabilities, polkit, SSH primes and host keys.
// The file name sorts last, so these see the socket tables of all others.

func init() { Register(hostReadsVulnerable, hostReadsHardened) }

// labProgram is one running program of the simulated server.
type labProgram struct {
	pid   int
	exe   string // as /proc/<pid>/exe shows it
	ports string // hexadecimal local ports it holds open, each between spaces
	maps  string // extra lines of its maps file
}

// quietMaps are deleted or memory-only files that every busy server has and
// that say nothing about updates.
const quietMaps = "7f00a0000000-7f00a0001000 rw-s 00000000 00:01 9 /dev/shm/cache (deleted)\n" +
	"7f00a1000000-7f00a1001000 rwxs 00000000 00:01 10 /memfd:jit (deleted)\n" +
	"7f00a2000000-7f00a2001000 r--s 00000000 08:01 11 /usr/lib/locale/locale-archive (deleted)\n" +
	"7f00a3000000-7f00a3001000 rw-p 00000000 00:00 0 [heap]\n"

// runPrograms gives every socket of the lab its own number, as a kernel does,
// and starts the programs that hold them.
func runPrograms(f *sys.Fake, programs []labProgram) {
	next := 50000
	inodes := map[string][]string{} // hexadecimal port -> sockets
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		p := "/proc/net/" + table
		lines := strings.Split(f.Files[p], "\n")
		for i, l := range lines {
			w := strings.Fields(l)
			if len(w) < 10 || !strings.HasSuffix(w[0], ":") {
				continue
			}
			next++
			_, port, _ := strings.Cut(w[1], ":")
			inodes[port] = append(inodes[port], fmt.Sprint(next))
			lines[i] = strings.TrimSuffix(l, w[len(w)-1]) + fmt.Sprint(next)
		}
		f.Files[p] = strings.Join(lines, "\n")
	}
	f.Links = map[string]string{}
	for _, p := range programs {
		dir := fmt.Sprintf("/proc/%d", p.pid)
		f.Links[dir+"/exe"] = p.exe
		f.Links[dir+"/fd/0"] = "/dev/null"
		n := 3
		for _, port := range strings.Fields(p.ports) {
			for _, inode := range inodes[port] {
				f.Links[fmt.Sprintf("%s/fd/%d", dir, n)] = "socket:[" + inode + "]"
				n++
			}
		}
		f.Files[dir+"/maps"] = "55d000000000-55d000100000 r-xp 00000000 08:01 1 " + p.exe + "\n" + p.maps + quietMaps
	}
}

// capsV2 builds a security.capability attribute of revision 2 with the given
// capability numbers permitted and effective.
func capsV2(caps ...int) []byte {
	b := make([]byte, 20)
	binary.LittleEndian.PutUint32(b, 0x02000001)
	for _, c := range caps {
		b[4+c/32*8+c%32/8] |= 1 << (c % 8) // the second half of the numbers follows the inheritable word
	}
	return b
}

func program(f *sys.Fake, path string, caps ...int) {
	owned(f, path, 0o755, 0, 0)
	if len(caps) > 0 {
		if f.Caps == nil {
			f.Caps = map[string][]byte{}
		}
		f.Caps[path] = capsV2(caps...)
	}
}

// publicKey writes an SSH public key line with made-up numbers of the given
// size. It is no real key.
func publicKey(algo string, bits int) string {
	var b bytes.Buffer
	part := func(p []byte) {
		_ = binary.Write(&b, binary.BigEndian, uint32(len(p))) // #nosec G115 -- a few hundred bytes
		b.Write(p)
	}
	part([]byte(algo))
	if algo == "ssh-rsa" {
		part([]byte{1, 0, 1})
		part(append([]byte{0, 0x80}, make([]byte, bits/8-1)...)) // the 0 keeps the number positive
	} else {
		part(make([]byte, bits/8))
	}
	return algo + " " + base64.StdEncoding.EncodeToString(b.Bytes()) + " root@lab\n"
}

func moduli(sizes ...int) string {
	s := "#\tLab file: the primes are not real\n"
	for _, n := range sizes {
		s += fmt.Sprintf("20260101000000 2 6 100 %d 2 F00D\n", n)
	}
	return s
}

const polkitLabRules = "/etc/polkit-1/rules.d/10-lab.rules"

func hostReadsVulnerable(f *sys.Fake) {
	runPrograms(f, []labProgram{
		{pid: 1, exe: "/usr/lib/systemd/systemd"},
		{pid: 640, exe: "/usr/sbin/sshd", ports: "0016"},
		// HOST-PKG-008: OpenSSL was updated, nginx was never restarted.
		{pid: 812, exe: "/usr/sbin/nginx", ports: "0050 01BB", maps: "7f0000000000-7f0000100000 r-xp 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/libssl.so.1.1 (deleted)\n"},
		{pid: 813, exe: "/usr/sbin/nginx", ports: "0050 01BB", maps: "7f0000000000-7f0000100000 r-xp 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/libssl.so.1.1 (deleted)\n"},
		{pid: 900, exe: "/usr/sbin/mysqld", ports: "0CEA"},
		{pid: 901, exe: "/usr/bin/redis-server", ports: "18EB"},
		{pid: 902, exe: "/usr/sbin/vsftpd", ports: "0015"},
		{pid: 903, exe: "/usr/bin/dockerd", ports: "0947"},
		{pid: 904, exe: "/usr/local/bin/kube-apiserver", ports: "192B"},
		{pid: 905, exe: "/usr/lib/erlang/erts-13.1/bin/beam.smp", ports: "3D38"},
		{pid: 906, exe: "/usr/bin/node", ports: "0BB8 240D"},
		{pid: 907, exe: "/usr/bin/java", ports: "1F49"},
		{pid: 908, exe: "/usr/sbin/ntpd", ports: "007B"},
		{pid: 909, exe: "/usr/bin/memcached", ports: "2BCB"},
		{pid: 910, exe: "/usr/sbin/snmpd", ports: "00A1"},
		{pid: 911, exe: "/usr/sbin/rsyslogd", ports: "0202"},
		// NET-LSN-002: a deleted program and one in /tmp answer the network.
		{pid: 912, exe: "/usr/local/bin/ollama (deleted)", ports: "2CAA"},
		{pid: 913, exe: "/tmp/.cache/agent", ports: "2710"},
	})

	// HOST-SEC-002: cloud keys that every account can read.
	f.Files["/home/deploy/.aws/credentials"] = ""
	f.Infos["/home/deploy/.aws/credentials"] = sys.FileInfo{Path: "/home/deploy/.aws/credentials", Mode: 0o644, UID: 1000, GID: 1000}
	f.Files["/home/deploy/.bash_history"] = ""
	f.Infos["/home/deploy/.bash_history"] = sys.FileInfo{Path: "/home/deploy/.bash_history", Mode: 0o600, UID: 1000, GID: 1000}

	// HOST-FS-026: any Python script can become root.
	program(f, "/usr/bin/python3.11", 7)
	program(f, "/usr/bin/ping", 13)

	// HOST-SUDO-005 and HOST-SUDO-006.
	dir(f, "/etc/polkit-1", 0o755)
	dir(f, "/etc/polkit-1/rules.d", 0o755)
	file(f, polkitLabRules, "// stop the password prompt\npolkit.addRule(function(action, subject) {\n    if (action.id.indexOf(\"org.freedesktop.systemd1.\") == 0) {\n        return polkit.Result.YES;\n    }\n});\n", 0o664)

	// HOST-SSH-019 and HOST-SSH-020.
	for k, v := range f.Commands {
		if strings.HasPrefix(k, "sshd -T") {
			f.Commands[k] = strings.Replace(v, "kexalgorithms ", "kexalgorithms diffie-hellman-group-exchange-sha256,", 1) +
				"hostkey /etc/ssh/ssh_host_rsa_key\nhostkey /etc/ssh/ssh_host_dsa_key\n"
		}
	}
	file(f, "/etc/ssh/moduli", moduli(2047, 2047, 3071, 4095), 0o644)
	file(f, "/etc/ssh/ssh_host_rsa_key.pub", publicKey("ssh-rsa", 2048), 0o644)
	file(f, "/etc/ssh/ssh_host_dsa_key.pub", publicKey("ssh-dss", 1024), 0o644)
}

func hostReadsHardened(f *sys.Fake) {
	runPrograms(f, []labProgram{
		{pid: 1, exe: "/usr/lib/systemd/systemd", ports: "0016"}, // socket activation
		{pid: 640, exe: "/usr/sbin/sshd", ports: "0016"},
		{pid: 812, exe: "/usr/sbin/nginx", ports: "0050 01BB"},
		{pid: 900, exe: "/usr/sbin/mysqld", ports: "0CEA"},
		{pid: 901, exe: "/usr/bin/redis-server", ports: "18EB"},
		{pid: 906, exe: "/usr/bin/node", ports: "0BB8"},
		{pid: 907, exe: "/usr/bin/java", ports: "1F90"},
		{pid: 908, exe: "/usr/sbin/ntpd", ports: "007B"},
		{pid: 950, exe: "/memfd:runc_cloned:/proc/self/exe (deleted)"}, // no port, so no concern
	})

	f.Files["/home/deploy/.aws/credentials"] = ""
	f.Infos["/home/deploy/.aws/credentials"] = sys.FileInfo{Path: "/home/deploy/.aws/credentials", Mode: 0o600, UID: 1000, GID: 1000}
	f.Files["/home/deploy/.bash_history"] = ""
	f.Infos["/home/deploy/.bash_history"] = sys.FileInfo{Path: "/home/deploy/.bash_history", Mode: fs.ModeSymlink | 0o777, Target: &sys.FileInfo{Path: "/dev/null", Mode: fs.ModeDevice | 0o666}}

	program(f, "/usr/bin/python3.11")
	program(f, "/usr/bin/ping", 13)
	program(f, "/usr/bin/newuidmap", 7)
	program(f, "/usr/bin/newgidmap", 6)

	dir(f, "/etc/polkit-1", 0o755)
	dir(f, "/etc/polkit-1/rules.d", 0o755)
	dir(f, "/usr/share/polkit-1", 0o755)
	dir(f, "/usr/share/polkit-1/rules.d", 0o755)
	file(f, polkitLabRules, "polkit.addRule(function(action, subject) {\n    if (action.id.indexOf(\"org.freedesktop.systemd1.\") == 0 && subject.isInGroup(\"wheel\")) {\n        return polkit.Result.AUTH_ADMIN_KEEP;\n    }\n});\n", 0o644)
	file(f, "/usr/share/polkit-1/rules.d/60-libvirt.rules", "polkit.addRule(function(action, subject) {\n    if (action.id == \"org.libvirt.unix.manage\" && subject.isInGroup(\"libvirt\")) {\n        return polkit.Result.YES;\n    }\n});\n", 0o644)

	file(f, "/etc/ssh/moduli", moduli(3071, 4095, 8191), 0o644)
	file(f, "/etc/ssh/ssh_host_rsa_key.pub", publicKey("ssh-rsa", 3072), 0o644)
	file(f, "/etc/ssh/ssh_host_ed25519_key.pub", publicKey("ssh-ed25519", 256), 0o644)
}
