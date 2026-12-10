package academy

// Advanced practice modules: zero trust and identity on one host (A9), report
// quality, metrics and regulatory context (A10) and incident handoff (A11).
// Registered from init so no other file's module list or glossary literal
// has to change. A10 names frameworks and laws by identifier only and makes
// no claim that any report shows conformity with them.

var advancedPractice = []Module{
	{
		ID: "A9", Title: "Zero Trust and Identity for a Single Host", Level: Applied, Minutes: 30,
		Prereqs: []string{"P2", "P7", "P15"},
		Summary: "What zero trust means on one server: no trust from network location and phishing-resistant sign-in. It covers SSH certificates, hardware keys, secrets managers and an identity for every service.",
		Objectives: []string{
			"State the core idea of NIST SP 800-207 and apply it to services on one host.",
			"Explain authenticator assurance levels and what makes an authenticator phishing-resistant.",
			"Compare static SSH keys with SSH certificates and FIDO hardware keys.",
			"Compare secrets in files with secrets from a secrets manager, and explain the first-secret problem.",
			"Give each service its own identity and least privilege.",
		},
		Sections: []Section{
			{"No Implicit Trust by Network Location", []string{
				"NIST SP 800-207 defines zero trust around one statement. No implicit trust is granted to assets or user accounts based solely on their physical or network location. Authentication and authorisation happen before a session is established, for the user and for the device.",
				"On one host that turns into a plain rule. Being on the internal network, or on the VPN, is not a credential. A database that accepts any connection from the office network trusts every machine in the office. A Redis instance with no password is not acceptable because it is internal.",
				"Old trust files are the clearest case. A .rhosts or hosts.equiv entry lets a named host log in with no password at all (HOST-USR-007). The SSH options that honour them are reported by HOST-SSH-011. Each service authenticates each caller, and the network is treated as hostile.",
				"Message brokers are a common case, because they often start life on a private network. NET-MQ-001 reports a broker such as Mosquitto, Kafka, NATS or RabbitMQ that accepts network clients with no authentication. Anyone who can connect can then read and forge the messages applications send each other.",
			}},
			{"Authenticator Assurance Levels", []string{
				"NIST SP 800-63B-4, published in July 2025, grades sign-in strength in three authenticator assurance levels. AAL1 allows a single factor. AAL2 needs two distinct factors, and a verifier has to offer at least one phishing-resistant option at that level. AAL3 needs a phishing-resistant authenticator whose private key cannot be exported.",
				"Phishing resistance has a precise meaning there. The protocol itself prevents a secret being disclosed to an impostor, without relying on the user to notice. Codes typed in by hand, including one-time codes, are not phishing-resistant. A hardware key that signs a challenge bound to the real site is.",
				"The same document says verifiers do not require periodic password changes and do not impose composition rules. A password used alone is at least fifteen characters. That is why HOST-PWD-005 reports forced rotation as a weakness, not a strength.",
			}},
			{"SSH Certificates and FIDO Keys", []string{
				"A line in authorized_keys never expires. Keys are copied between laptops, left behind by people who moved on and rarely reviewed. HOST-SSH-013 reports keys for root with no restrictions and key files with loose permissions.",
				"An SSH certificate fixes the lifetime. A certificate authority key signs a user's public key with ssh-keygen. The signature carries the principals the user may log in as and a validity period, which can be hours. The server trusts the authority through TrustedUserCAKeys, not each key. When the certificate expires, access ends without anyone editing a file.",
				"A FIDO key fixes theft. OpenSSH has supported hardware authenticators since release 8.2, with the key types ed25519-sk and ecdsa-sk. The private key cannot be used without the device, and a touch is needed for each signature. The verify-required option also asks for a PIN.",
				"Together with HOST-SSH-002, passwords off, and HOST-SSH-008, strict authentication settings, these give SSH sign-in that needs something you hold and cannot be phished.",
			}},
			{"Secrets Managers Versus Files", []string{
				"A secret in a file is read by backups, by other accounts when the mode is wrong, and by anyone who copies the disk. It is rarely rotated, because rotation means editing every copy. HOST-SEC-001 reports secrets in world-readable files, and HOST-SYSD-005 reports secrets written into service unit files.",
				"A secrets manager keeps secrets in one place. Each read is authenticated, authorised and logged. Many can issue short-lived credentials on demand, so a stolen value soon stops working. Rotation becomes one change.",
				"The host still has to prove who it is to the manager. If that proof is another long-lived secret in a file, little has been gained. This is the first-secret problem. The better answer is an identity the platform vouches for, such as a cloud machine role or a service account token. On a single machine, systemd can hand a credential to one service only.",
			}},
			{"Service Identity", []string{
				"People are not the only identities. Every service is one too. Give each service its own account, so a compromise of the web application is not a compromise of the backup job. HOST-SYSD-001 reports custom services that run as root.",
				"Give each service its own credentials for what it calls, scoped to what it needs. One database user per application, with rights on one database, is the least privilege from module F1 applied to identity. Then the logs can say which service did what, which a shared account never can.",
			}},
			{"Worked Example: Tightening One Host", []string{
				"A scan of an application server gives five identity findings. SSH accepts passwords. Root's authorized_keys has fourteen keys, some from former staff. The database password sits in a world-readable environment file. The application runs as root. Redis listens on the internal network with no password.",
				"The plan takes them in order of exposure. Password sign-in is turned off once every administrator has a hardware key. The fourteen keys are replaced by certificates valid for eight hours, signed after a second factor. The environment file is restricted to one account, and then replaced by a credential fetched at start.",
				"The application moves to its own account. Redis is bound to loopback and given authentication. A re-scan against the first report shows five fixed. Nothing here needed a new network. Every change removed a place where location or possession of a file was the only proof.",
			}},
			{"What One Host Cannot Show", []string{
				"A full zero trust design has parts that are not on the server: an identity provider, device checks and a policy decision point. The CISA Zero Trust Maturity Model, version 2.0, describes the journey in four stages: Traditional, Initial, Advanced and Optimal. A host review shows whether one server is ready to take part. It does not show that the organisation has arrived.",
			}},
			{"In Summary", []string{
				"Network location is not a credential. Prefer phishing-resistant sign-in, such as hardware keys, and give SSH access an expiry with certificates. Move secrets out of files, solve the first-secret problem with a platform identity, and give every service its own account and least privilege.",
			}},
		},
		KeyTerms:      []string{"Zero Trust", "Phishing-Resistant Authentication", "Authenticator Assurance Level", "SSH Certificate", "FIDO Security Key", "Secrets Manager", "Service Identity", "Secrets Management", "Public-Key Authentication"},
		RelatedChecks: []string{"HOST-SSH-001", "HOST-SSH-002", "HOST-SSH-008", "HOST-SSH-011", "HOST-SSH-013", "HOST-SEC-001", "HOST-USR-007", "HOST-SYSD-001", "HOST-SYSD-005", "HOST-PWD-005", "NET-MQ-", "NET-MQ-001"},
		Lab: []string{
			"Run: openvapt demo --only HOST-SSH-,HOST-SEC-001,HOST-SYSD-001,HOST-SYSD-005,HOST-USR-007 --out a9 and sort the findings into trust by location, trust by a stored secret and trust with no expiry.",
			"On your own machine: ssh -Q key | grep sk and say which hardware-backed key types your client supports.",
			"On a server you administer: sudo sshd -T | grep -Ei 'trustedusercakeys|authenticationmethods|passwordauthentication|pubkeyauthentication' and say whether the server could accept certificates today.",
			"On the same server, count the lines in each authorized_keys file you are allowed to read, and write beside each key who owns it and when it was last needed. Keys nobody can name go on a removal list for the owner to approve.",
			"Write a before and after table for one service you run: who it is, how it proves that, what it may reach, and when each credential expires.",
		},
		Quiz: []Question{
			{"What is the core statement of NIST SP 800-207?", []string{"No implicit trust is granted based solely on physical or network location", "Internal networks are trusted", "Firewalls are no longer needed", "Passwords are replaced by network addresses"}, 0, "Zero trust removes location as a reason to trust. Authentication and authorisation happen before each session."},
			{"Which authenticator is phishing-resistant in the sense of NIST SP 800-63B-4?", []string{"A one-time code typed in by hand", "A code sent by text message", "A long password", "A hardware key that signs a challenge bound to the real site"}, 3, "Phishing resistance comes from the protocol, not from the user's care. Manually entered codes can be relayed to an impostor."},
			{"What does an SSH certificate add that a plain authorized_keys entry lacks?", []string{"Faster logins", "A validity period and a list of principals, signed by an authority the server trusts", "A longer key", "Encryption of the session"}, 1, "Access ends when the certificate expires, with no file to edit. The server trusts the authority through TrustedUserCAKeys."},
			{"What is the first-secret problem?", []string{"The first password is always weak", "Secrets managers store only one secret", "A host needs some credential to reach the secrets manager, and storing that one in a file moves the problem", "The first login is never logged"}, 2, "The answer is an identity the platform vouches for, such as a machine role, in place of another stored secret."},
			{"Why should each service have its own account and credentials?", []string{"To use more disk space", "So one compromise does not expose everything, and logs can say which service acted", "Because root cannot run services", "To avoid using TLS"}, 1, "Separate identities limit the damage and make actions attributable."},
			{"A database accepts any connection from the office network with no password. Which idea does that break?", []string{"Defence in depth only", "Log rotation", "Availability", "No implicit trust by network location"}, 3, "Being on a network is not a credential. Every service authenticates every caller."},
		},
		Refs: []Ref{
			{"NIST SP 800-207, Zero Trust Architecture", "https://csrc.nist.gov/pubs/sp/800/207/final"},
			{"NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management", "https://pages.nist.gov/800-63-4/sp800-63b.html"},
			{"OpenBSD, ssh-keygen(1)", "https://man.openbsd.org/ssh-keygen"},
			{"OpenBSD, sshd_config(5)", "https://man.openbsd.org/sshd_config"},
			{"CISA, Zero Trust Maturity Model", "https://www.cisa.gov/zero-trust-maturity-model"},
			{"systemd, System and Service Credentials", "https://systemd.io/CREDENTIALS/"},
			{"OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"},
		},
	},
	{
		ID: "A10", Title: "Report Quality, Metrics and Regulatory Context", Level: Applied, Minutes: 30,
		Prereqs: []string{"A3", "P26"},
		Summary: "What makes a finding worth acting on, which numbers describe a remediation programme honestly, how to write for executives and engineers, and how findings feed well-known frameworks without claiming conformity.",
		Objectives: []string{
			"Judge a finding against stated quality criteria and rewrite a weak one.",
			"Calculate mean time to remediate, reopen rate and coverage, and name the ways each can mislead.",
			"Write an executive view and a technical view from the same data.",
			"Explain how assessment results feed ISO/IEC 27001:2022, PCI DSS, NIS2, DORA and the Cyber Resilience Act.",
			"Explain why a scan report is evidence of an activity and not proof of conformity.",
		},
		Sections: []Section{
			{"What Makes a Finding Good", []string{
				"Module A3 covered the shape of a report. This module is about the quality of what goes in it. NIST SP 800-115 expects a report to describe each weakness, its risk and a recommended fix. A finding that cannot be acted on is noise with a severity attached.",
				"Use seven criteria. Specific: it names one problem on one item. Evidenced: it shows the line, value or response that was seen. Reproducible: it says how to see the same thing again. Rated: the severity has a stated reason. Actionable: the fix is a concrete change. Verifiable: it says how to confirm the fix. Honest: it states what is uncertain.",
				"Compare two versions. A weak one says that SSH is misconfigured on the server. A strong one names the file and the line that permits root login, and gives the exact setting to change. It adds the command that shows the effective value and the check that will pass afterwards. The second can be handed to someone who was not in the room.",
			}},
			{"Two Readers, Two Views", []string{
				"An executive reads one page. That page says what is at risk in business terms, how this month compares with last month, and which decisions are needed. It avoids identifiers and jargon. It states the main limitation in one sentence.",
				"An engineer reads the finding list. Each entry has the evidence, the fix, the verification step and an owner. Both views come from the same data, so they cannot disagree. OpenVAPT writes HTML and Markdown for people and JSON and SARIF for tools, from one result set.",
			}},
			{"Metrics That Mean Something", []string{
				"NIST SP 800-55 Volume 1 is the public guide to choosing information security measures. Its advice is to measure what informs a decision. Three measures cover most remediation programmes.",
				"Mean time to remediate is the average number of days from when a finding was first reported to when a re-scan showed it fixed. Report it per severity, and give the median as well, because one very old finding distorts an average. Reopen rate is the number of findings that came back divided by the number closed. Coverage is the assets assessed divided by the assets in the inventory.",
				"Each can mislead. A count of open findings rewards not looking. Time to remediate falls if hard findings are simply accepted. Coverage says nothing about depth. A scan that ended with incomplete checks, OpenVAPT's exit code 4, covered less than its host count suggests. Show the numbers together, with the rule used to calculate each.",
			}},
			{"Worked Example: A Month in Numbers", []string{
				"An organisation has 40 servers in its inventory. During the month 34 were scanned, so coverage is 85 percent. Twenty findings were closed. Added together they had been open for 180 days, so the mean time to remediate is 9 days. Two of the twenty came back in a later scan, a reopen rate of 10 percent.",
				"The executive paragraph writes itself. Six servers were not assessed and are the first action. Fixes take about nine days on average. One fix in ten does not hold, which points at how changes are deployed. No sentence in it claims the servers are free of weaknesses.",
			}},
			{"Where Findings Feed Frameworks", []string{
				"Assessment results are an input to many management frameworks and laws. ISO/IEC 27001:2022 lists the management of technical vulnerabilities as Annex A control 8.8. PCI DSS version 4.0.1 groups the regular testing of systems and networks under its Requirement 11. Read each standard itself for what it asks, since both are published by their owners under their own terms.",
				"In the European Union, the NIS2 Directive, (EU) 2022/2555, requires covered entities to adopt cybersecurity risk-management measures and to report significant incidents. The Digital Operational Resilience Act, Regulation (EU) 2022/2554, has applied to financial entities since 17 January 2025 and includes digital operational resilience testing. The Cyber Resilience Act, Regulation (EU) 2024/2847, requires manufacturers to handle vulnerabilities in their products.",
				"Other regions have rules of the same kind. In the United States, the Securities and Exchange Commission adopted disclosure rules for listed companies in July 2023. A company discloses a material cybersecurity incident, generally within four business days of deciding it is material. Each year it also describes how it assesses and manages cybersecurity risk. The Cyber Incident Reporting for Critical Infrastructure Act of 2022 sets a 72 hour window for reporting covered incidents to CISA. Its reporting duties start only when CISA's final rule takes effect. In Singapore, the Cybersecurity Act places duties on owners of critical information infrastructure, including reporting incidents.",
				"These are examples from three regions and two industry standards. Other countries and sectors have their own rules. Find out which apply to you, in the place where you and your systems are.",
			}},
			{"No Compliance Claim", []string{
				"A scan report shows that an assessment happened on a date, with a stated scope and method, and what it found. That is evidence of an activity. Whether an organisation meets a standard or a law is decided by auditors, assessors or regulators, who look at much more than one report.",
				"So choose words with care. Write that a report supports the evidence for a control, never that it meets the control. OpenVAPT maps its checks to standards by identifier only, to help a reader find the related text. It does not certify anything, and neither does a report made with it. Put the limitations section where a hurried reader will see it.",
			}},
			{"In Summary", []string{
				"A good finding is specific, evidenced, reproducible, rated, actionable, verifiable and honest. Give executives one page and engineers the detail, from the same data. Measure time to remediate, reopen rate and coverage together. Findings feed frameworks and laws as evidence of activity, and a report never proves conformity.",
			}},
		},
		KeyTerms:      []string{"Finding Quality", "Mean Time to Remediate", "Reopen Rate", "Coverage", "Executive Summary", "Evidence", "Limitations"},
		RelatedChecks: []string{"NET-LSN-001", "HOST-CVE-003"},
		Lab: []string{
			"Run: openvapt demo --lab vulnerable --out a10a and pick three findings. Score each against the seven quality criteria and say which criterion the report's own wording already meets.",
			"Rewrite this weak finding to meet all seven criteria, using the evidence in a10a/report.md: The web server has TLS problems.",
			"Run: openvapt demo --lab hardened --baseline a10a/report.json --out a10b and then openvapt diff a10a/report.json a10b/report.json . Treat the two reports as scans 12 days apart and calculate the number fixed and the mean time to remediate. Two scans cannot give a reopen rate. Say what third scan you would need to measure one, and what you would count in it.",
			"Write a one-page executive view of the result: what is at risk, the trend, two decisions needed and one sentence of limitation. Use no check identifiers.",
			"Find the limitations statement in a10a/report.md. Write one sentence saying how the report could support evidence for a vulnerability management control, without the words meets or compliant.",
		},
		Quiz: []Question{
			{"Which finding is the most actionable?", []string{"SSH is misconfigured", "The file /etc/ssh/sshd_config permits root login; set PermitRootLogin no, then confirm with sshd -T", "Several problems were found", "Security should be improved"}, 1, "It names the item, the evidence, the fix and the verification step, so someone who was not there can act on it."},
			{"Twenty findings were closed after a combined 180 days open. What is the mean time to remediate?", []string{"3,600 days", "20 days", "9 days", "160 days"}, 2, "Mean time to remediate is total days open divided by findings closed: 180 divided by 20 is 9."},
			{"What does a reopen rate of 10 percent mean?", []string{"One closed finding in ten came back", "Ten percent of servers were rescanned", "Ten percent of findings are critical", "The scan covered ten percent of assets"}, 0, "Reopen rate is findings that returned divided by findings closed. It points at fixes that do not hold."},
			{"34 of 40 inventoried servers were scanned. What should the executive view say first?", []string{"Coverage was complete", "Nothing, because 85 percent is high", "The network is fully protected", "Six servers were not assessed, and that is the first action"}, 3, "Coverage is assets assessed over assets in the inventory. The unassessed ones are unknown exposure."},
			{"A clean scan report is shown to an auditor. What does it demonstrate?", []string{"That the organisation meets the standard", "That no vulnerabilities exist", "That an assessment with a stated scope and method took place and what it found", "That no further testing is needed"}, 2, "A report is evidence of an activity. Conformity is judged by auditors and regulators, on much more than one report."},
			{"Why give the median as well as the mean time to remediate?", []string{"One very old finding can distort the average", "The median is always lower", "Standards forbid averages", "The median counts open findings"}, 0, "An average hides the tail. Showing both tells the reader whether a few old findings are dominating."},
		},
		Refs: []Ref{
			refNIST115,
			{"NIST SP 800-55 Vol. 1, Measurement Guide for Information Security: Volume 1, Identifying and Selecting Measures", "https://csrc.nist.gov/pubs/sp/800/55/v1/final"},
			{"ISO, ISO/IEC 27001:2022 (catalogue page)", "https://www.iso.org/standard/27001"},
			{"PCI Security Standards Council, Document Library (PCI DSS)", "https://www.pcisecuritystandards.org/document_library/"},
			{"Directive (EU) 2022/2555, NIS2 (EUR-Lex)", "https://eur-lex.europa.eu/eli/dir/2022/2555/oj"},
			{"Regulation (EU) 2022/2554, Digital Operational Resilience Act (EUR-Lex)", "https://eur-lex.europa.eu/eli/reg/2022/2554/oj"},
			{"CISA, Cyber Incident Reporting for Critical Infrastructure Act of 2022 (CIRCIA)", "https://www.cisa.gov/topics/cyber-threats-and-advisories/information-sharing/cyber-incident-reporting-critical-infrastructure-act-2022-circia"},
			refCRA,
		},
	},
	{
		ID: "A11", Title: "Incident Handoff", Level: Applied, Minutes: 25,
		Prereqs: []string{"P16", "P21", "A1"},
		Summary: "What to do when an assessment turns up signs that someone has already broken in. Stop, preserve what you saw, and respect the order of volatility and chain of custody. Call the right people, and understand why rebuilding usually beats repairing.",
		Objectives: []string{
			"Recognise findings that may be signs of compromise and not only weaknesses.",
			"Stop an assessment without destroying evidence.",
			"State the order of volatility from RFC 3227.",
			"Keep a chain of custody for what you hand over.",
			"Decide who to call, and explain when to rebuild instead of repair.",
		},
		Sections: []Section{
			{"When a Scan Stops Being an Assessment", []string{
				"An assessor looks for weaknesses. Sometimes the output shows something else: a sign that an intruder was there first. At that moment the job changes. The rules of engagement from module F4 list this as a stop condition, and the task is now to hand over cleanly.",
				"NIST SP 800-61 Rev. 3 treats incident response as part of managing cybersecurity risk as a whole. It expects roles and contacts to be decided before anything happens. An assessor is usually not the incident responder. Knowing where your role ends is the skill this module teaches.",
			}},
			{"Signs of Compromise in Scan Output", []string{
				"Some findings have two readings. An extra account with user ID 0 may be an old mistake or an intruder's way back in (HOST-USR-001). The same is true of an unknown key in root's authorized_keys (HOST-SSH-013). It is true of a scheduled job that runs a program from a writable folder (HOST-CRON-001). It is true of a set-user-ID program outside the known baseline (HOST-FS-016).",
				"Missing evidence is a sign as well. Audit rules that are not locked, or logs that are not forwarded, are weaknesses (HOST-AUD-007, HOST-AUD-011). Logs that stop on a certain day are a question. So is a listening port that no installed package explains (NET-LSN-001).",
				"None of these proves an intrusion. Each is a lead. The honest wording is that the finding is consistent with compromise and needs a responder's judgement. OpenVAPT reports weaknesses. It is not designed to detect intruders, and a clean report says nothing about whether one is present.",
			}},
			{"Stop and Preserve", []string{
				"Stop testing. Do not fix the finding, delete the strange file, remove the account or reboot the machine. Every one of those destroys information a responder needs, and a reboot wipes memory.",
				"Do as little as possible on the system. Do not run clean-up or scanning tools on it. Write down the time, in UTC, what you saw and every command you ran from that point. Keep the report. A signed OpenVAPT report can later be checked with openvapt verify to show it was not edited.",
				"Report through a channel the suspected system does not carry. If the mail server may be compromised, do not send the warning by email. Use the phone numbers in the rules of engagement.",
			}},
			{"Order of Volatility", []string{
				"RFC 3227 gives guidelines for collecting evidence. Its central rule is to collect from the most volatile to the least. Its example order starts with registers and cache. Next come the routing table, ARP cache, process table, kernel statistics and memory. Then come temporary file systems, then disk.",
				"After the disk come remote logging and monitoring data relevant to the system. Then come the physical configuration and network topology, and last the archival media. The same document warns against shutting down before collection is complete, and against trusting the programs on the system itself.",
				"Collection is the responder's work, with their own tools. The assessor's part is to avoid destroying the volatile layers before they arrive. That is why the first instruction is to leave the machine running and untouched.",
			}},
			{"Chain of Custody", []string{
				"Evidence is only useful if people can trust where it has been. A chain of custody is the written record that shows it. RFC 3227 asks for where, when and by whom the evidence was discovered and collected. It asks who handled or examined it, who had custody and how it was stored. It asks for each transfer to be recorded.",
				"For an assessor this is small and practical. Record the report's file name, its hash and the time it was written. Hand over a copy, keep the original unchanged and note who received it and when. If you took a photograph of a screen, the same applies.",
			}},
			{"Who to Call", []string{
				"Follow the reporting chain agreed in advance. The first call goes to the system owner's named contact, who brings in the incident response lead. Do not widen the circle yourself. Who tells customers, insurers, the hosting provider, a national incident response team or a regulator is the owner's decision.",
				"Duties to notify differ by country and by sector, and some have short deadlines. The owner needs legal and privacy advice for the places where they operate. An outsider who finds a problem has a different route. RFC 9116 defines the security.txt file that tells them whom to contact, and WEB-SEC-001 checks whether a site publishes one.",
			}},
			{"Rebuild Versus Repair", []string{
				"Once an intruder may have had root, nothing on the system can be trusted to report truthfully, including its own tools and logs. Removing the one thing you found leaves whatever you did not find. For that reason the usual answer is to rebuild.",
				"Rebuilding means installing from known-good media, restoring data from a backup taken before the intrusion and changing every credential the system held. It means fixing the weakness that let the intruder in. It ends with a fresh scan as a new baseline and closer monitoring for a while.",
				"Repair in place fits only when the extent of the change is fully known and limited, for example a single unprivileged account with good logs kept elsewhere. That judgement belongs to the responders and the owner.",
			}},
			{"Worked Example: The Extra Key", []string{
				"During an authorised review, a scan reports an unrestricted key in root's authorized_keys that the administrator does not recognise. It also reports a scheduled job that runs a script from /tmp. Either could be an old shortcut. Together they meet the stop condition.",
				"The assessor stops. She notes the time in UTC and the two findings. She runs nothing further and does not open the script. She phones the primary contact from the rules of engagement, not the server's own mail. She hands over a copy of the signed report with its hash and records who took it.",
				"Her handoff note has five lines: what was seen, when, on which host, what she ran before and after, and what she did not touch. The responders find the key was added three weeks earlier. The owner chooses to rebuild. The assessment resumes on the new server, with a new baseline.",
			}},
			{"In Summary", []string{
				"Some findings may be signs of an intrusion, and none of them proves one. When you see them, stop and preserve: change nothing, record everything, keep the machine running. Respect the order of volatility and the chain of custody. Call the agreed contact by a separate channel, and expect the answer to be a rebuild.",
			}},
		},
		KeyTerms:      []string{"Indicator of Compromise", "Incident Handoff", "Order of Volatility", "Chain of Custody", "Stop Condition", "Evidence", "Audit Trail"},
		RelatedChecks: []string{"HOST-MAL-", "HOST-USR-001", "HOST-SSH-013", "HOST-CRON-", "HOST-FS-016", "HOST-AUD-007", "HOST-AUD-011", "NET-LSN-001", "WEB-SEC-001"},
		Lab: []string{
			"Run: openvapt demo --out a11 and pick three findings that could be either an old mistake or a sign of compromise. For each, write both readings and what a responder would need to tell them apart.",
			"Put these in order of volatility, most volatile first, and check your answer against RFC 3227 section 2.1: disk, archival media, memory and process table, temporary file systems, remote logs, registers and cache.",
			"Run: openvapt verify a11/report.json and note what it reports. Then record the file name, a SHA-256 hash of the file and the time, as the first line of a chain of custody record.",
			"Write a five-line handoff note for one finding from step 1: what was seen, when in UTC, on which host, what was run before and after, and what was not touched.",
			"Write the list of people your own rules of engagement would name for this call, with a channel for each that does not depend on the affected server.",
		},
		Quiz: []Question{
			{"A scan shows an unknown key in root's authorized_keys. What should the assessor do first?", []string{"Delete the key", "Run a malware scanner on the server", "Reboot the server", "Stop testing, change nothing, record what was seen and call the agreed contact"}, 3, "Fixing, deleting and rebooting destroy evidence. The role changes to preserving and handing over."},
			{"Why should the machine not be rebooted?", []string{"It takes too long", "Memory and other volatile evidence would be lost", "The scan would have to be repeated", "Reboots are logged"}, 1, "RFC 3227 warns against shutting down before evidence collection is complete. Memory is among the most volatile layers."},
			{"In the RFC 3227 example order, which comes first?", []string{"Archival media", "Disk", "Registers and cache", "Remote logging data"}, 2, "Collection runs from most to least volatile: registers and cache, then tables and memory, temporary file systems, disk, remote logs, configuration and topology, archival media."},
			{"What does a chain of custody record show?", []string{"Who collected the evidence, when, how it was stored and every transfer", "The severity of each finding", "The price of the investigation", "The intruder's identity"}, 0, "It lets others trust where the evidence has been. A hash and a transfer log are the practical minimum for an assessor."},
			{"The mail server may be compromised. How should the warning be sent?", []string{"By email from that server", "By a separate channel, such as the phone numbers in the rules of engagement", "By a ticket on the same server", "It should not be sent"}, 1, "An intruder may be reading what the system carries. Use a channel the suspected system does not."},
			{"Why is rebuilding usually preferred after a possible root compromise?", []string{"It is always cheaper", "Backups are never needed", "Repair is forbidden", "Nothing on the system can be trusted, and removing one item leaves whatever was not found"}, 3, "With root, an intruder can alter tools and logs. A rebuild from known-good media, with new credentials and the entry weakness fixed, removes the doubt."},
		},
		Refs: []Ref{
			{"NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile", "https://csrc.nist.gov/pubs/sp/800/61/r3/final"},
			{"RFC 3227, Guidelines for Evidence Collection and Archiving", "https://www.rfc-editor.org/rfc/rfc3227.html"},
			{"NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident Response", "https://csrc.nist.gov/pubs/sp/800/86/final"},
			{"RFC 9116, A File Format to Aid in Security Vulnerability Disclosure", "https://www.rfc-editor.org/rfc/rfc9116.html"},
			refNIST115,
		},
	},
}

var advancedPracticeTerms = map[string]string{
	// Mandatory Access Control is a key term of module P1 (HOST-MAC-001).
	"Mandatory Access Control":          "A kernel-enforced policy, such as AppArmor or SELinux, that limits what a program may do whatever its user or file permissions allow; not the same as MAC meaning message authentication code.",
	"Zero Trust":                        "A design approach in which no user, device or service is trusted because of where it sits on the network; each request is authenticated and authorised.",
	"Phishing-Resistant Authentication": "Sign-in in which the protocol itself prevents a secret being disclosed to an impostor site, for example a hardware key signing a challenge bound to the real site.",
	"Authenticator Assurance Level":     "One of three grades, AAL1 to AAL3, that NIST SP 800-63B uses for the strength of a sign-in.",
	"SSH Certificate":                   "A user or host public key signed by a certificate authority key, carrying the permitted principals and a validity period, so access can expire on its own.",
	"FIDO Security Key":                 "A hardware authenticator that holds a private key which cannot be copied off it and signs only when the user touches it; OpenSSH uses it through the -sk key types.",
	"Secrets Manager":                   "A service that stores secrets centrally, authenticates and logs every read, and can issue short-lived credentials on demand.",
	"Service Identity":                  "The account and credentials that belong to one service alone, so its actions can be limited and attributed.",
	"Finding Quality":                   "How well a finding can be acted on: whether it is specific, evidenced, reproducible, rated with a reason, actionable, verifiable and honest about uncertainty.",
	"Mean Time to Remediate":            "The average time from when a finding was first reported to when a re-scan confirmed it fixed, usually given per severity.",
	"Reopen Rate":                       "The number of closed findings that came back, divided by the number closed in the same period.",
	"Coverage":                          "The share of what should be assessed that was assessed, for example assets scanned divided by assets in the inventory.",
	"Executive Summary":                 "The short opening part of a report that tells a decision maker what is at risk, the trend and the decisions needed, without technical detail.",
	"Indicator of Compromise":           "An observation, such as an unknown account or key, that is consistent with an intrusion and needs investigation; it is a lead, not proof.",
	"Incident Handoff":                  "Passing a suspected intrusion from the person who noticed it to the incident responders, with a record of what was seen and touched.",
	"Order of Volatility":               "The rule of collecting evidence from the shortest-lived, such as memory, to the longest-lived, such as archival media, set out in RFC 3227.",
	"Chain of Custody":                  "The written record of who collected a piece of evidence, when and how, where it was kept and every transfer since.",
}

func init() {
	Modules = append(Modules, advancedPractice...)
	addGlossary(advancedPracticeTerms)
	// The semester course must teach every module.
	if c := CourseByID("semester-14"); c != nil {
		for i := range c.Sessions {
			switch c.Sessions[i].Week {
			case 5:
				c.Sessions[i].Modules = append(c.Sessions[i].Modules, "A9")
			case 13:
				c.Sessions[i].Modules = append(c.Sessions[i].Modules, "A11")
			case 14:
				c.Sessions[i].Modules = append(c.Sessions[i].Modules, "A10")
			}
		}
	}
}
