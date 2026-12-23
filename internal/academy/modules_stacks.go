package academy

// Practitioner modules on service hardening, firewall correlation,
// application servers and CMS hardening.
var stacks = []Module{
	{
		ID: "P11", Title: "Service Hardening With systemd", Level: Practitioner, Minutes: 25,
		Summary: "How systemd starts services, why most services should not run as root, and how a few unit settings contain a compromised application.",
		Prereqs: []string{"P1"},
		Objectives: []string{
			"Read a systemd unit file and its drop-ins and know which settings win.",
			"Explain why a service's user, program location and unit file permissions decide what an attacker gains.",
			"Apply basic sandboxing settings and keep secrets out of unit files.",
		},
		Sections: []Section{
			{"How a Service Starts", []string{
				"systemd reads a service's unit file from /usr/lib/systemd/system or /lib/systemd/system (packages) or /etc/systemd/system (the administrator), then applies drop-in files from <name>.service.d/*.conf in order. A drop-in therefore overrides the unit file it extends. ExecStart= names the program, User= the account it runs as. With no User= the service runs as root.",
				"Application services written by administrators, such as a Node.js API or a Django site, are the code most exposed to the internet. Running them as root turns any bug in the application into full control of the machine.",
			}},
			{"Who Can Change What Runs", []string{
				"A service is only as trustworthy as the files that define it. Suppose a normal user can edit the unit file, or replace the program it starts, such as a binary in /tmp or a world-writable file. That user can make systemd run their code as root at the next restart. This is a well-known privilege escalation and persistence technique (MITRE ATT&CK T1543.002 and T1574.010).",
			}},
			{"Sandboxing in a Few Lines", []string{
				"systemd can confine a service without changing its code. NoNewPrivileges=yes stops it gaining privileges through setuid programs. ProtectSystem=strict mounts the operating system read-only for it. PrivateTmp=yes gives it its own /tmp. ProtectHome=yes hides home directories. ReadWritePaths= then lists the few folders it really needs to write. systemd-analyze security <unit> scores how exposed a unit is and suggests more options.",
			}},
			{"Secrets Do Not Belong in Unit Files", []string{
				"Unit files are readable by every user, and systemctl show prints a service's Environment= values to anyone. Passwords and tokens belong in a root-only EnvironmentFile= or, better, in systemd credentials (LoadCredential=), which only the service can read.",
			}},
			{"In Summary", []string{
				"A systemd unit can run a service as a dedicated user inside a sandbox. Each hardening option removes something an attacker could abuse.",
			}},
		},
		KeyTerms:      []string{"Service Unit", "Sandboxing", "Least Privilege", "Privilege Escalation"},
		RelatedChecks: []string{"HOST-SYSD-"},
		Lab: []string{
			"Run: openvapt demo --only HOST-SYSD- --out p11 and list, for each vulnerable unit, the line you would add or change.",
			"Compare the shop-api.service unit in the vulnerable and hardened labs (internal/lab/fixtures_stacks.go) setting by setting.",
			"On a test machine: systemd-analyze security  and pick the service with the worst score; add NoNewPrivileges=yes with systemctl edit and re-run.",
		},
		Quiz: []Question{
			{"A system service unit has no User= line. Which account runs the service?", []string{"nobody", "root", "the user who installed it", "a dynamic user"}, 1, "Without User= or DynamicUser=, systemd runs a system service as root."},
			{"Why is a world-writable unit file dangerous?", []string{"Any user can change ExecStart= and have their program run as root", "It wastes disk space", "systemd refuses to start it", "It slows down boot"}, 0, "Whoever controls the unit controls what root runs at the next restart."},
			{"Where should a service's database password go?", []string{"Environment= in the unit file", "The service's Description=", "A root-only EnvironmentFile= or a systemd credential", "A comment in the unit file"}, 2, "Unit files and Environment= values are visible to every local user."},
			{"What does ProtectSystem=strict do?", []string{"Runs the service as nobody", "Blocks network access", "Gives the service its own /tmp", "Mounts the operating system read-only for the service"}, 3, "The service can then write only to the paths listed in ReadWritePaths=. Its own /tmp is PrivateTmp=."},
			{"A unit file and a drop-in in <name>.service.d/ set the same option differently. Which value normally applies?", []string{"The unit file's", "The drop-in's, because drop-ins are applied after the unit file", "Whichever file is larger", "Neither, because systemd refuses to start the unit"}, 1, "systemd reads the unit file, then applies drop-ins in order, so a drop-in overrides it."},
			{"Which command scores how exposed a unit is?", []string{"systemctl status", "ss -tlnp", "journalctl -u", "systemd-analyze security"}, 3, "systemd-analyze security rates a unit's exposure and suggests sandboxing options."},
		},
		Refs: []Ref{{"systemd.exec(5)", "https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html"}, {"systemd, System and Service Credentials", "https://systemd.io/CREDENTIALS/"}, {"MITRE ATT&CK T1543.002, Systemd Service", "https://attack.mitre.org/techniques/T1543/002/"}},
	},
	{
		ID: "P12", Title: "Firewall Policy Versus What Is Listening", Level: Practitioner, Minutes: 20,
		Summary: "Why \"the firewall is on\" is not the same as \"the service is protected\". How to compare firewall rules with the sockets that are really open.",
		Prereqs: []string{"P3"},
		Objectives: []string{
			"Read incoming allow rules from ufw, nftables and iptables.",
			"Correlate firewall rules with listening sockets to find real exposure and stale rules.",
			"Explain how Docker's published ports bypass ufw and the INPUT chain.",
		},
		Sections: []Section{
			{"Exposure Has Two Halves", []string{
				"A service is reachable from the internet when it listens on a non-loopback address and the firewall lets traffic to its port through. Checking either half alone misleads. A default-deny firewall with \"allow 3306 from anywhere\" exposes the database as much as no firewall at all. An allow rule for a port nothing listens on is a hole waiting for the next service.",
				"OpenVAPT reads the listening sockets from /proc/net. It reads the incoming allow rules from ufw status verbose, nft list ruleset or iptables -S. Then it labels each socket: allowed from anywhere, allowed from a restricted source, blocked by default deny, or reachable because nothing filters it.",
			}},
			{"Stale Rules", []string{
				"Rules outlive the services they were added for. Each single-port allow rule should match something that listens; if it does not, delete it or write down why it stays. Ranges (for passive FTP or media) are reviewed by hand.",
				"Rules also have to come back. They live in the kernel and are gone after a restart unless a service loads them. NET-FW-007 asks systemd whether the firewall in use starts at boot, and whether two firewall services would overwrite each other.",
			}},
			{"Docker and the Firewall", []string{
				"Docker writes its own iptables rules for published ports (-p 8080:80) into the nat table and the DOCKER chain. Traffic reaches them before ufw's rules or the INPUT policy. A container port can therefore be open to the world while ufw reports it denied. Publish on 127.0.0.1 behind a reverse proxy, or filter in the DOCKER-USER chain, which Docker evaluates first and never overwrites.",
			}},
			{"In Summary", []string{
				"A firewall rule only matters if it matches what is listening. Compare the two lists. Remove stale rules and close unexpected ports.",
			}},
		},
		KeyTerms:      []string{"Firewall", "Default Deny", "Attack Surface", "Stale Rule"},
		RelatedChecks: []string{"NET-FW-003", "NET-FW-004", "NET-FW-005", "NET-FW-006", "NET-FW-007"},
		Lab: []string{
			"Run: openvapt demo --only NET-FW-,NET-LSN- --out p12 and read the exposure map in NET-FW-006 for both labs (--lab vulnerable and --lab hardened).",
			"On a test machine with ufw: ufw status verbose  and  ss -tlnp ; pair every ALLOW rule with a listening socket by hand.",
			"Explain in two sentences why ufw deny 8080 does not stop docker run -p 8080:80 nginx.",
		},
		Quiz: []Question{
			{"The firewall default-denies incoming traffic but has 'allow 3306 from Anywhere', and MySQL listens on 0.0.0.0. Is MySQL exposed?", []string{"No, the default is deny", "No, MySQL asks for a password anyway", "Only over IPv6", "Yes, the allow rule opens it to every address"}, 3, "An explicit allow rule overrides the default policy for that port. A password is a separate layer, not a firewall."},
			{"Why remove an allow rule for a port nothing listens on?", []string{"It slows the firewall", "It is required by law", "Anything later started on that port becomes reachable without a decision", "Firewalls cannot store unused rules"}, 2, "Stale rules are latent exposure waiting for the next service."},
			{"Where should you filter traffic to Docker-published ports?", []string{"In ufw only", "In the DOCKER-USER chain, or publish on 127.0.0.1", "In the OUTPUT chain", "In the INPUT chain"}, 1, "Docker's rules are reached before ufw and the INPUT chain. DOCKER-USER is evaluated first and Docker never overwrites it."},
			{"Which two things must both be true for a service to be reachable from the internet?", []string{"It listens on a non-loopback address and the firewall lets traffic to its port through", "It has a domain name and a certificate", "It runs as root and listens on port 80", "The firewall is off and the service uses TLS"}, 0, "Exposure has two halves. Checking either one alone misleads."},
			{"ufw reports port 8080 denied, but a container runs with -p 8080:80. What is likely?", []string{"The port is closed, because ufw always wins", "The container port is open, because Docker's rules are reached before ufw's", "Only IPv6 clients can connect", "Docker refuses to start the container"}, 1, "Docker writes its own rules for published ports, so ufw never sees that traffic."},
			{"How should an allow rule for a port range, such as passive FTP, be handled?", []string{"Delete it automatically", "Change it to allow from anywhere", "Ignore it, because ranges are always safe", "Review it by hand"}, 3, "A range cannot be matched to one listener, so a person decides whether it still has a purpose."},
		},
		Refs: []Ref{{"NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy", "https://csrc.nist.gov/pubs/sp/800/41/r1/final"}, {"Docker documentation, Packet filtering and firewalls", "https://docs.docker.com/engine/network/packet-filtering-firewalls/"}},
	},
	{
		ID: "P13", Title: "Application Servers: Tomcat, Node.js and Python", Level: Practitioner, Minutes: 30,
		Summary: "The recurring mistakes when Java, JavaScript and Python applications go to production: exposed app ports, debuggers, development servers, default credentials and unsupported runtimes.",
		Prereqs: []string{"P6"},
		Objectives: []string{
			"Explain why application servers belong behind a reverse proxy, bound to loopback.",
			"Recognise debuggers and development servers that give remote code execution.",
			"Harden the Tomcat Manager, AJP connector and shutdown port, and Django's production settings.",
		},
		Sections: []Section{
			{"Behind the Proxy", []string{
				"Tomcat (8080), Node.js (3000), Gunicorn or Django (8000) and PHP-FPM (9000) are meant to sit behind nginx or Apache. The proxy terminates TLS, adds security headers and absorbs slow clients. Binding them to 127.0.0.1 keeps those protections in front of every request. Some default ports are worse than unprotected websites. The Node.js inspector (9229), Tomcat AJP (8009), PHP-FPM FastCGI and Jupyter (8888) can all hand out code execution to whoever connects.",
			}},
			{"Debuggers and Development Servers", []string{
				"node --inspect opens the V8 debugger with no authentication. The Flask and Werkzeug debugger runs Python typed into an error page. Django with DEBUG = True prints source, settings and SQL on every error. manage.py runserver, flask run and python -m http.server are documented as not for production. In a systemd service, all of these show up in ExecStart= and Environment=, which is where OpenVAPT looks.",
			}},
			{"Tomcat", []string{
				"The Manager application deploys WAR files, so it is code execution behind a password. Limit it to localhost with a RemoteAddrValve or remove it. Never keep default users such as tomcat/s3cret in tomcat-users.xml. AJP is a trusted protocol with no user authentication. Ghostcat (CVE-2020-1938) read files through any reachable AJP port. Disable the connector, or bind it to loopback with a secret. Disable the shutdown port (port=\"-1\") and delete the examples and docs applications.",
			}},
			{"Runtimes Age Out", []string{
				"Node.js release lines reach end of life on a published schedule; after that there are no security releases. Up to Node.js 26, only even-numbered lines became long-term support (LTS) lines. From Node.js 27 the project plans one major release a year, and each one moves to LTS. Run a line that is in LTS and plan upgrades before the date, the same way as for the operating system and PHP.",
			}},
			{"In Summary", []string{
				"Application servers belong behind a reverse proxy on loopback. Remove default apps and credentials. Turn off debug mode and keep the runtime supported.",
			}},
		},
		KeyTerms:      []string{"Reverse Proxy", "Debug Mode", "Default Credentials", "End of Life"},
		RelatedChecks: []string{"NET-APP-", "WEB-TOM-", "WEB-NODE-", "WEB-PY-"},
		Lab: []string{
			"Run: openvapt demo --only NET-APP-,WEB-TOM-,WEB-NODE-,WEB-PY- --out p13",
			"For each vulnerable service in internal/lab/fixtures_stacks.go, write the corrected ExecStart= and Environment= lines.",
			"Read the Tomcat server.xml in both labs and explain what each of the three changes prevents.",
		},
		Quiz: []Question{
			{"Why bind Gunicorn to 127.0.0.1:8000 instead of 0.0.0.0:8000?", []string{"So every request passes through the hardened reverse proxy", "It is faster", "Gunicorn requires it", "It uses less memory"}, 0, "Loopback binding keeps the proxy's TLS, headers and slow-client protection in front of the app."},
			{"What does node --inspect=0.0.0.0:9229 give an attacker who can connect?", []string{"Read-only logs", "The ability to run any JavaScript in the application", "Nothing without a password", "A list of running processes only"}, 1, "The inspector has no authentication."},
			{"What is the safest fix for an unused Tomcat AJP connector?", []string{"Change its port", "Add a firewall rule for port 80", "Remove or comment out the connector", "Bind it to 0.0.0.0 with a secret"}, 2, "A connector that does not exist cannot be attacked. If it is needed, bind it to loopback with a secret."},
			{"Which of these is documented as not for production?", []string{"Gunicorn behind nginx", "A systemd service unit", "nginx as a reverse proxy", "manage.py runserver"}, 3, "Django's development server, flask run and python -m http.server are all documented as not for production."},
			{"Why is the Tomcat Manager application sensitive?", []string{"It only changes the log level", "It only shows the Tomcat version", "It deploys WAR files, so it is code execution behind a password", "It serves static files"}, 2, "Anyone who logs in to the Manager can deploy and run code. Limit it to localhost or remove it."},
			{"What happens after a Node.js release line reaches end of life?", []string{"There are no more security releases", "It gets security fixes for five more years", "It becomes an LTS line", "It is removed from servers automatically"}, 0, "End of life means no more security releases, so plan upgrades before the date."},
		},
		Refs: []Ref{{"Apache Tomcat, Security Considerations", "https://tomcat.apache.org/tomcat-10.1-doc/security-howto.html"}, {"Django, Deployment checklist", "https://docs.djangoproject.com/en/6.1/howto/deployment/checklist/"}, {"OWASP Node.js Security Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html"}},
	},
	{
		ID: "P14", Title: "CMS Hardening in Depth: WordPress, Joomla and Drupal", Level: Practitioner, Minutes: 25,
		Summary: "Beyond version banners: protecting CMS configuration files, switching off debug output and in-browser code editing, and keeping security updates flowing.",
		Prereqs: []string{"P6"},
		Objectives: []string{
			"Set safe permissions on wp-config.php, configuration.php and settings.php.",
			"Turn off debug output and the WordPress file editor in production.",
			"Explain why disabling automatic security updates is a high-risk choice.",
		},
		Sections: []Section{
			{"The Configuration File Is the Crown Jewel", []string{
				"wp-config.php, Joomla's configuration.php and Drupal's settings.php hold the database password and the keys that sign logins. They are also PHP code that runs on every request. Readable by every user, they leak the site to anyone with a shell on the server; writable by others, they become a backdoor. Owner read and write, web server group read (640) is a common safe setting.",
			}},
			{"Debug Output and the File Editor", []string{
				"WP_DEBUG with display on, or Joomla debug and maximum error reporting, print paths and internals into pages. The WordPress Theme and Plugin File Editors let any administrator change PHP from the browser. One stolen admin session then becomes code execution. DISALLOW_FILE_EDIT turns them off.",
			}},
			{"Updates and Fingerprints", []string{
				"WordPress delivers security fixes as automatic minor updates; switching them off leaves the site exposed until someone updates by hand. Version files such as Joomla's joomla.xml manifest and Drupal's CHANGELOG.txt tell attackers exactly which advisories apply. Removing the fingerprint is not a substitute for patching, but there is no reason to publish it.",
			}},
			{"In Summary", []string{
				"A CMS is attacked through its admin pages, plugins and exposed files. Hide versions, lock down file permissions, remove installers and keep everything updated.",
			}},
		},
		KeyTerms:      []string{"Hardening", "Fingerprinting", "Debug Mode", "Patch Management"},
		RelatedChecks: []string{"WEB-CMS-"},
		Lab: []string{
			"Run: openvapt demo --only WEB-CMS- --out p14 and sort the findings by effort.",
			"Write the wp-config.php lines that fix WEB-CMS-006, WEB-CMS-007 and WEB-CMS-008, and the chmod that fixes WEB-CMS-004 and WEB-CMS-005.",
		},
		Quiz: []Question{
			{"What does define('DISALLOW_FILE_EDIT', true) prevent?", []string{"Uploading images", "Installing security updates", "Logging in", "Editing theme and plugin PHP files from the dashboard"}, 3, "It removes the in-browser code editors. Automatic security updates keep working."},
			{"Why is a world-readable wp-config.php a problem on a shared server?", []string{"It is not; it has no secrets", "Every local user can read the database password and keys", "It slows WordPress", "Only the web server can read it anyway"}, 1, "The file holds credentials and the keys that sign logins."},
			{"Is hiding the CMS version enough protection?", []string{"Yes", "Only for Drupal", "No, it only removes a hint; patching is what fixes vulnerabilities", "Yes, if a web firewall is also used"}, 2, "Fingerprint removal complements patching and never replaces it."},
			{"Which permission is a common safe setting for wp-config.php?", []string{"640: owner read and write, web server group read", "666", "777", "755"}, 0, "640 lets the owner edit and the web server read, and keeps everyone else out."},
			{"Why is switching off WordPress automatic minor updates a high-risk choice?", []string{"Minor updates only change themes", "Minor updates carry security fixes, so the site stays exposed until someone updates by hand", "It stops the admin pages loading", "It deletes plugins"}, 1, "WordPress delivers security fixes as automatic minor updates."},
			{"What do Joomla's joomla.xml manifest and Drupal's CHANGELOG.txt give an attacker?", []string{"The exact version, so they know which advisories apply", "The database password", "Administrator sessions", "Nothing useful"}, 0, "Version files point attackers at the advisories that apply. There is no reason to publish them."},
		},
		Refs: []Ref{{"WordPress, Hardening WordPress", "https://developer.wordpress.org/advanced-administration/security/hardening/"}, {"Joomla, Security Checklist", "https://docs.joomla.org/Security_Checklist"}, {"Drupal, Securing file permissions and ownership", "https://www.drupal.org/docs/administering-a-drupal-site/security-in-drupal/securing-file-permissions-and-ownership"}},
	},
}
