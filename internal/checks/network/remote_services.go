package network

import (
	"context"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// NET-SVC-005 to NET-SVC-007: SNMP, the rsync daemon, and the VNC and xrdp
// remote desktops, read from their configuration files and service units.
// Detection only: no SNMP, rsync, VNC or RDP traffic is sent.

// snmpAgentLoopback reports whether every agentaddress is a loopback
// address. An unset agentaddress, or one that names only a port, listens on
// every interface.
func snmpAgentLoopback(addrs []string) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		a = strings.ToLower(a)
		for _, p := range []string{"udp6:", "tcp6:", "udpv6:", "tcpv6:", "udpipv6:", "tcpipv6:", "udp:", "tcp:", "dtlsudp:", "tlstcp:"} {
			a = strings.TrimPrefix(a, p)
		}
		host := hostOf(a)
		if host == "" || strings.Trim(host, "0123456789") == "" {
			return false // only a port: every interface
		}
		if !loopbackHost(host) {
			return false
		}
	}
	return true
}

// snmpEvaluate reads snmpd.conf. It names the directive and, for the two
// well-known default names only, the community; any other community string
// is a secret and is never copied.
func snmpEvaluate(files []confText) (bad, notes []string) {
	var agent []string
	type community struct{ path, directive, name, source string }
	var comms []community
	for _, f := range files {
		for _, line := range stripHash(f.Text) {
			fl := strings.Fields(line)
			if len(fl) < 2 {
				continue
			}
			switch d := strings.ToLower(fl[0]); d {
			case "agentaddress":
				agent = append(agent, listTokens(strings.Join(fl[1:], ","))...)
			case "rocommunity", "rwcommunity", "rocommunity6", "rwcommunity6":
				// snmpd accepts quoted tokens: rocommunity "public" 10.0.0.0/8
				c := community{path: f.Path, directive: d, name: unquote(fl[1])}
				if len(fl) > 2 {
					c.source = unquote(fl[2])
				}
				comms = append(comms, c)
			case "com2sec", "com2sec6":
				args := fl[1:]
				if len(args) >= 2 && args[0] == "-Cn" {
					args = args[2:]
				}
				if len(args) >= 3 {
					comms = append(comms, community{path: f.Path, directive: d, name: unquote(args[2]), source: unquote(args[1])})
				}
			}
		}
	}
	if snmpAgentLoopback(agent) {
		return nil, []string{"agentaddress is loopback only: " + strings.Join(agent, ", ")}
	}
	for _, c := range comms {
		src := strings.ToLower(c.source)
		if loopbackHost(src) || strings.HasPrefix(src, "127.") {
			continue
		}
		open := src == "" || src == "default" || src == "0.0.0.0/0" || src == "::/0" || strings.HasPrefix(src, "-")
		name := strings.ToLower(c.name)
		wellKnown := name == "public" || name == "private"
		write := strings.HasPrefix(c.directive, "rw")
		switch {
		case wellKnown && open:
			bad = append(bad, c.path+": "+c.directive+" "+name+" with no source restriction")
		case wellKnown:
			bad = append(bad, c.path+": "+c.directive+" uses the default community name "+name)
		case open:
			kind := "read"
			if write {
				kind = "write"
			}
			bad = append(bad, c.path+": "+c.directive+" (name not shown) grants "+kind+" access with no source restriction")
		}
	}
	if len(comms) == 0 {
		notes = append(notes, "no SNMP v1 or v2c community is defined")
	}
	return bad, notes
}

func unquote(v string) string { return strings.Trim(v, `"'`) }

// rsyncEvaluate reads rsyncd.conf: global parameters, then one section per
// module. A module inherits the global value of a parameter it does not set.
func rsyncEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		secs := parseINI(f.Text)
		global := secs[0]
		if addr, ok := global.get("address"); ok && loopbackHost(addr) {
			notes = append(notes, f.Path+": the daemon listens on loopback only (address = "+addr+")")
			continue
		}
		param := func(m iniSection, key string) string {
			if v, ok := m.get(key); ok {
				return v
			}
			v, _ := global.get(key)
			return v
		}
		for _, m := range secs[1:] {
			auth := strings.TrimSpace(param(m, "auth users")) != ""
			hosts := false
			for _, h := range listTokens(param(m, "hosts allow")) {
				if h != "*" && h != "0.0.0.0/0" && h != "::/0" {
					hosts = true
				}
			}
			writable := false
			if v := param(m, "read only"); v != "" && !truthy(v) {
				writable = true
			}
			switch {
			case !auth && !hosts:
				bad = append(bad, f.Path+": ["+m.Name+"] has neither auth users nor hosts allow, so anyone can use it")
			case writable && (!auth || !hosts):
				bad = append(bad, f.Path+": ["+m.Name+"] is writable (read only = no) without both auth users and hosts allow")
			}
		}
		if len(secs) == 1 {
			notes = append(notes, f.Path+": no module is defined")
		}
	}
	return bad, notes
}

// rsyncExpand resolves the &merge and &include lines of rsyncd.conf, as
// rsyncd.conf(5) describes them: a merged file (or the *.inc files of a
// folder) is read in place of the line; an included file (or the *.conf
// files of a folder) defines modules of its own, which inherit the parent's
// global values and the included file's own leading values. Only paths under
// /etc are followed, at most 50 files, one level deep. complete is false
// when something named was not read.
func rsyncExpand(ctx context.Context, s sys.System, f confText) (confText, bool) {
	var body, tail strings.Builder
	complete, n := true, 0
	for _, line := range strings.Split(strings.ReplaceAll(f.Text, "\r\n", "\n"), "\n") {
		fl := strings.Fields(line)
		if len(fl) < 2 || (fl[0] != "&include" && fl[0] != "&merge") {
			body.WriteString(line + "\n")
			continue
		}
		merge, target := fl[0] == "&merge", path.Clean(fl[1])
		if !strings.HasPrefix(target, "/etc/") {
			complete = false
			continue
		}
		paths := []string{target}
		if st, err := s.Stat(target); err != nil {
			continue
		} else if st.IsDir {
			ext := "/*.conf"
			if merge {
				ext = "/*.inc"
			}
			paths, _ = s.Glob(target + ext)
			sort.Strings(paths)
		}
		for _, p := range paths {
			if n++; n > 50 {
				complete = false
				break // the cap is tested before the file is opened
			}
			r, err := s.ReadFile(ctx, p)
			if err != nil {
				complete = false
				continue
			}
			text := string(r.Data)
			complete = complete && r.Complete && !strings.Contains(text, "&include") && !strings.Contains(text, "&merge")
			if merge {
				body.WriteString(text + "\n")
				continue
			}
			secs := parseINI(text)
			for _, m := range secs[1:] {
				tail.WriteString("[" + m.Name + "]\n")
				for k, v := range m.KV {
					tail.WriteString(k + " = " + v + "\n")
				}
				for k, v := range secs[0].KV {
					if _, own := m.KV[k]; !own {
						tail.WriteString(k + " = " + v + "\n")
					}
				}
			}
		}
	}
	return confText{Path: f.Path, Text: body.String() + tail.String()}, complete
}

func rsyncRun(ctx context.Context, s sys.System) []check.Result {
	files, complete := readTexts(ctx, s, "/etc/rsyncd.conf")
	if len(files) == 0 {
		return []check.Result{check.SkipR("/etc/rsyncd.conf", "Configuration was not found")}
	}
	full, ok := rsyncExpand(ctx, s, files[0])
	bad, notes := rsyncEvaluate([]confText{full})
	switch {
	case len(bad) > 0:
		return []check.Result{check.FailR(full.Path, "An rsync module has no access control", bad...)}
	case !complete || !ok:
		return []check.Result{check.IncompleteR(full.Path, "Configuration input was truncated, or a file named by an &include or &merge line was not read")}
	}
	return []check.Result{check.PassR(full.Path, "Every rsync module is limited by auth users or hosts allow", notes...)}
}

var vncNoAuthArg = regexp.MustCompile(`(?i)-securitytypes[= ]+("?)none\b|(^|\s)-nopw(\s|$)`)

var vncLocalArg = regexp.MustCompile(`(^|\s)-localhost(\s+(yes|1|true)|\s+-|\s*$)`)

// remoteDesktopRun judges xrdp.ini, the TigerVNC configuration files and
// service units that start a VNC server.
func remoteDesktopRun(ctx context.Context, s sys.System) []check.Result {
	var res []check.Result
	files, complete := readTexts(ctx, s, "/etc/xrdp/xrdp.ini")
	for _, f := range files {
		var bad []string
		for _, sec := range parseINI(f.Text) {
			if sec.Name != "globals" {
				continue
			}
			// crypt_level governs Standard RDP Security only, which is not
			// offered when security_layer is tls (xrdp.ini(5)).
			if layer, _ := sec.get("security_layer"); strings.EqualFold(layer, "tls") {
				continue
			}
			if v, ok := sec.get("crypt_level"); ok && (strings.EqualFold(v, "low") || strings.EqualFold(v, "none")) {
				bad = append(bad, "crypt_level = "+v)
			}
		}
		switch {
		case len(bad) > 0:
			res = append(res, check.FailR(f.Path, "xrdp uses weak or no session encryption", bad...))
		case !complete:
			res = append(res, check.IncompleteR(f.Path, "Configuration input was truncated"))
		default:
			res = append(res, check.PassR(f.Path, "xrdp does not use the low encryption level"))
		}
	}
	vnc, vncComplete := readTexts(ctx, s, "/etc/tigervnc/vncserver-config-mandatory", "/etc/tigervnc/vncserver-config-defaults", "/root/.vnc/config", "/home/*/.vnc/config")
	for _, f := range vnc {
		types, local := "", false
		perl, localSet := false, false
		for _, line := range stripHash(f.Text) {
			k, v, _ := strings.Cut(line, "=")
			// Debian writes these files in Perl form: $SecurityTypes = "VncAuth";
			v = strings.Trim(strings.TrimSpace(v), `"';`)
			k = strings.TrimSpace(k)
			switch strings.ToLower(strings.TrimLeft(k, "-$")) {
			case "securitytypes":
				types = strings.ToLower(v)
				perl = strings.HasPrefix(k, "$")
			case "localhost":
				local, localSet = strings.TrimSpace(v) == "" || truthy(v), true
			}
		}
		// The Debian tigervncserver wrapper, which reads the Perl form,
		// listens on loopback only when $localhost is not set and a None
		// type is allowed (tigervncserver(1), -localhost).
		if perl && !localSet {
			local = true
		}
		none := false
		for _, t := range listTokens(types) {
			none = none || t == "none"
		}
		switch {
		case none && !local:
			res = append(res, check.FailR(f.Path, "VNC accepts connections with no authentication", "SecurityTypes = "+types))
		case !vncComplete:
			res = append(res, check.IncompleteR(f.Path, "Configuration input was truncated"))
		case none:
			res = append(res, check.PassR(f.Path, "SecurityTypes includes None, but the server accepts loopback connections only"))
		default:
			res = append(res, check.PassR(f.Path, "VNC does not allow the None security type"))
		}
	}
	for _, u := range collect.Units(ctx, s) {
		cmd := u.Get("service.execstart")
		prog := strings.ToLower(u.Program())
		if !strings.Contains(prog, "vnc") {
			continue
		}
		local := vncLocalArg.MatchString(cmd)
		switch {
		case vncNoAuthArg.MatchString(cmd) && !local:
			res = append(res, check.FailR(u.Path, "A service unit starts a VNC server with no authentication", "ExecStart uses -SecurityTypes None or -nopw"))
		case !u.Complete:
			res = append(res, check.IncompleteR(u.Path, "The unit file was truncated or unreadable"))
		default:
			res = append(res, check.PassR(u.Path, "The VNC service unit does not turn authentication off for network clients"))
		}
	}
	if len(res) == 0 {
		return []check.Result{check.SkipR("xrdp and VNC", "No xrdp or VNC configuration was found")}
	}
	return res
}

func init() {
	check.Register(&check.Check{
		ID:        "NET-SVC-005",
		Title:     "SNMP Default or Unrestricted Community",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatNetwork,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "snmpd accepts the community name public or private, or a community with no source restriction.",
		Rationale: "An SNMP v1 or v2c community string is a password sent in clear text. The names public and private are the first ones anyone tries, and a community with no source restriction answers the whole network. Read access discloses interfaces, routes, processes and software; write access can change the device.",
		Detection: "Reads /etc/snmp/snmpd.conf and its snmpd.conf.d fragments without comments. It flags rocommunity, rwcommunity and com2sec lines whose community is public or private, or whose source is missing, default or every address. Lines limited to loopback are ignored, and so is the whole file when agentaddress names loopback addresses only. Only the two default names are ever shown; other community strings are not copied.",
		Fix:       "Use SNMPv3 with authentication and privacy (createUser with SHA and AES, then rouser name priv) and remove the community lines. Where v2c must stay, choose a long random community and add the monitoring server's address as the source. Restart snmpd afterwards.",
		Verify:    "grep -nE '^(ro|rw)community|^com2sec' /etc/snmp/snmpd.conf  shows no public or private name and a source on every line.",
		Refs: []check.Ref{
			{Title: "Net-SNMP snmpd.conf(5), Access Control", URL: "https://www.net-snmp.org/docs/man/snmpd.conf.html"},
			{Title: "CISA Alert TA17-156A, Reducing the Risk of SNMP Abuse", URL: "https://www.cisa.gov/news-events/alerts/2017/06/05/reducing-risk-snmp-abuse"},
		},
		Standards: check.Standards{CWE: []string{"CWE-1392", "CWE-319"}, OWASP: []string{"A07:2025"}, NIST: []string{"IA-5", "AC-17", "SC-7"}, CISTopic: "Remove default credentials from network management services"},
		Run:       textRun([]string{"/etc/snmp/snmpd.conf", "/etc/snmp/snmpd.conf.d/*.conf"}, "snmpd accepts a default or unrestricted community", "No default or unrestricted SNMP community was found", snmpEvaluate),
	})
	check.Register(&check.Check{
		ID:        "NET-SVC-006",
		Title:     "rsync Daemon Module Without Access Control",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatData,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		Summary:   "An rsync daemon module has neither auth users nor hosts allow, or is writable without both.",
		Rationale: "The rsync daemon has no encryption and, by default, no login. A module with neither a user list nor a host list hands its files to anyone who connects, and a writable module lets them replace those files.",
		Detection: "Parses /etc/rsyncd.conf as global parameters followed by modules, with global values inherited. Files named by its &include and &merge lines are read too when they are under /etc (for a folder, its *.conf or *.inc files). A module fails when it has neither auth users nor a hosts allow list that names specific hosts, or when read only is off while either of the two is missing. A daemon whose address parameter is loopback passes.",
		Fix:       "Give every module auth users with a secrets file (mode 600) and a hosts allow list, keep read only = yes unless uploads are needed, or stop the daemon and use rsync over SSH instead.",
		Verify:    "rsync rsync://127.0.0.1/  lists modules; listing a module's files should then ask for a password.",
		Refs: []check.Ref{
			{Title: "rsyncd.conf(5)", URL: "https://download.samba.org/pub/rsync/rsyncd.conf.5"},
		},
		Standards: check.Standards{CWE: []string{"CWE-306", "CWE-732"}, OWASP: []string{"A01:2025", "A07:2025"}, NIST: []string{"AC-3", "IA-2", "SC-7"}, CISTopic: "Restrict file transfer services to named users and hosts"},
		Run:       check.Careful(rsyncRun),
	})
	check.Register(&check.Check{
		ID:        "NET-SVC-007",
		Title:     "VNC Without Authentication or xrdp With Weak Encryption",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatIdentity,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "A VNC server is started with no authentication, or xrdp uses its low encryption level.",
		Rationale: "A remote desktop is a full interactive session. VNC with the None security type or -nopw gives that session to anyone who reaches the port. The low level of classic RDP security encrypts only one direction with a 40 bit key, so the screen content can be read on the network.",
		Detection: "Reads /etc/xrdp/xrdp.ini for crypt_level = low or none in [Globals], unless security_layer is tls, where that setting has no effect; the TigerVNC files under /etc/tigervnc and the .vnc/config files of root and home accounts for SecurityTypes containing None (the files in home folders are never read through a symbolic link); and service units whose program is a VNC server for -SecurityTypes None or -nopw. A VNC server limited to loopback with the localhost option is not flagged, and neither is a Debian wrapper file in Perl form that leaves $localhost unset, because that wrapper then listens on loopback only when a None type is allowed.",
		Fix:       "TigerVNC: set SecurityTypes to TLSVnc or X509Vnc (or VncAuth with localhost, reached through an SSH tunnel). x11vnc: replace -nopw with -rfbauth and -localhost. xrdp: set security_layer=negotiate and crypt_level=high, with a TLS certificate.",
		Verify:    "grep -ri securitytypes /etc/tigervnc ~/.vnc/config  and  grep -n crypt_level /etc/xrdp/xrdp.ini  show no None and no low.",
		Refs: []check.Ref{
			{Title: "TigerVNC Xvnc(1), SecurityTypes", URL: "https://tigervnc.org/doc/Xvnc.html"},
			{Title: "xrdp.ini(5), crypt_level", URL: "https://manpages.debian.org/bookworm/xrdp/xrdp.ini.5.en.html"},
		},
		Standards: check.Standards{CWE: []string{"CWE-306", "CWE-326"}, OWASP: []string{"A07:2025", "A04:2025"}, NIST: []string{"AC-17", "IA-2", "SC-8"}, CISTopic: "Require authentication and encryption for remote desktop access"},
		Run:       withUnitsGap(check.Careful(remoteDesktopRun)),
	})
}
