package academy

// Governance and risk modules: rules of engagement (F4), threat modelling
// (F5), prioritisation with CVSS v4.0, EPSS, KEV and SSVC (P26) and exposure
// management (P27). Registered from init so no other file's module list or
// glossary literal has to change. Every fact that names a date, a version or
// a requirement level was checked against the cited primary source.

var refCVSS4 = Ref{"FIRST, CVSS v4.0 Specification Document", "https://www.first.org/cvss/v4.0/specification-document"}
var refKEV = Ref{"CISA Known Exploited Vulnerabilities Catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}
var refATTACK = Ref{"MITRE ATT&CK", "https://attack.mitre.org/"}
var refCISControls81 = Ref{"CIS Critical Security Controls v8.1", "https://www.cisecurity.org/controls/v8-1"}

var governanceRisk = []Module{
	{
		ID: "F4", Title: "Rules of Engagement and Authorisation in Practice", Level: Foundation, Minutes: 25,
		Prereqs: []string{"F2"},
		Summary: "What a written authorisation and rules of engagement must contain before any test starts: scope, time windows, stop conditions, data handling and who is told what.",
		Objectives: []string{
			"List the contents of an authorisation letter and say who has the authority to sign it.",
			"Write scope, exclusions, a test window and stop conditions for a small assessment.",
			"Set data handling and retention rules for evidence and reports.",
			"Explain why a cloud or hosting provider's testing policy binds a test even when the customer agrees.",
			"Fill in a one-page rules of engagement template for an assessment of one server.",
		},
		Sections: []Section{
			{"Authorisation Comes From the Right Person", []string{
				"Module F2 said that testing needs written permission. This module turns that rule into a document. NIST SP 800-115 calls it the rules of engagement and treats it as an output of planning. The PTES pre-engagement section covers the same ground from the tester's side. It lists scoping, lines of communication, emergency contacts and permission to test. OSSTMM 3 has its own rules of engagement for how a tester behaves.",
				"An authorisation letter names the organisation, the systems, the dates and the people who will test. It is signed by someone with authority over those systems. A user of a system is not its owner. A tenant is not the landlord. A developer with a login to a server usually cannot authorise a test of it. If you are unsure who can sign, the test has not been authorised yet.",
				"Keep the letter short and exact. State what is permitted, by whom, on which targets and between which dates. State who to call if something goes wrong. Both sides keep a signed copy, and the tester has it to hand during the work.",
			}},
			{"Scope, Exclusions and Third Parties", []string{
				"Scope is a list, not a description. Write host names, addresses, applications and accounts one by one. Write the excluded items as carefully as the included ones. Common exclusions are production databases, payment systems, safety systems and anything shared with other customers.",
				"Third parties are the usual trap. A website may sit behind a content delivery network, on a rented server, with mail and DNS at other companies. The customer can authorise only what the customer controls. Each other party needs its own permission or stays out of scope. PTES gives this its own heading, Dealing with Third Parties.",
				"State the permitted activities as well as the targets. A read-only configuration review, an unauthenticated network scan and an exploitation attempt carry very different risk. OpenVAPT fixes both choices in code. The target is the machine it runs on, and the activity is read-only detection. You still need the right to run it there.",
			}},
			{"Test Windows, Stop Conditions and the Reporting Chain", []string{
				"A test window says when work may happen, in a named time zone. It avoids payroll runs, releases and backups. It also says who is told before work starts, so the operations team does not treat the test as an attack.",
				"Stop conditions say when the tester stops and calls. Typical ones are a service that slows or fails, and personal or payment data appearing on screen. Others are signs that someone else has already broken in, and anything that turns out to be outside scope. Stopping is never a failure. Carrying on is.",
				"The reporting chain names people, not departments. It gives a primary and a backup contact on each side, with phone numbers that work outside office hours. It says how urgent findings are sent and which channel carries sensitive detail. It says who receives the final report and who may share it further.",
			}},
			{"Data Handling and Retention", []string{
				"An assessment produces sensitive material: configuration lines, account names and sometimes secrets. Decide before the test where this is stored, who can read it and how it is sent. Collect the least data that proves a finding. Do not copy personal data when a file name or a count is enough.",
				"Set a retention period and a deletion method, and write both down. Many teams keep the final report and delete raw evidence after an agreed number of days. OpenVAPT writes its report files readable only by the user who ran it. It also redacts the secrets it recognises from evidence. That is a design choice, not a promise that a report is harmless to share. Read it before you send it.",
			}},
			{"Cloud and Hosting Provider Policies", []string{
				"A rented server runs on someone else's infrastructure. The provider's published testing policy applies to you, whatever your customer signs. Policies differ between providers and change over time. Read the current one before each engagement and keep a dated copy with the letter.",
				"Amazon Web Services is one example among many. Its policy lets customers test a published list of their own services without prior approval. It prohibits denial of service testing and request flooding. It does not permit assessment of the provider's own infrastructure. Other providers publish their own rules, and they are not the same.",
				"A read-only review that runs on your own virtual machine and sends nothing over the network is the lowest-risk kind of test. The duty to check the provider's policy is still yours.",
			}},
			{"Worked Example: A One-Page Rules of Engagement", []string{
				"A small company wants its one web server assessed. The template below is the whole document. Parties: the company, represented by its head of IT, and the named assessor, an employee of the company. OpenVAPT is for Own Use only, so an outside assessor may not run it on a client's server. Authority: the head of IT confirms that the company rents and administers the server. Targets: one virtual machine, given by host name and address. Exclusions: the provider's control panel, the mail service and the payment gateway.",
				"Activities: a local, read-only configuration review with OpenVAPT, and nothing else. Window: Saturday 02:00 to 04:00 in the company's time zone, with the operations lead told on Friday. Stop conditions: any service alarm, any personal data in output, any sign of an earlier intrusion. Contacts: two names and two phone numbers on each side.",
				"Data: reports stay on the server and on one encrypted laptop. Raw output is deleted after 30 days, and the final report is kept for one year. Reporting: critical findings by phone the same day, and the full report within five working days, to the head of IT only. Provider policy: read on a stated date, with a copy attached. Signatures and a date close the page.",
			}},
			{"In Summary", []string{
				"Authorisation is a signed document from someone with authority over the target. It lists scope and exclusions, a test window, stop conditions, contacts and data rules. A provider's policy binds you as well. Write it all down before you run anything.",
			}},
		},
		KeyTerms:      []string{"Rules of Engagement", "Scope", "Authorisation Letter", "Test Window", "Stop Condition", "Data Retention"},
		RelatedChecks: []string{"NET-LSN-001", "WEB-SEC-001"},
		Lab: []string{
			"Run: openvapt scan --dry-run and list every kind of file, command and request it names. Next to each kind, write the line of your rules of engagement that would permit it.",
			"Run: openvapt demo --out f4 and treat the simulated server as the target. Write a one-page rules of engagement for it under the headings of the worked example: parties, authority, targets, exclusions, activities, window, stop conditions, contacts, data, reporting and provider policy.",
			"Run: openvapt terms and read the acknowledgements. Note which ones concern your right to assess the machine, and compare their wording with your authorisation paragraph.",
			"Find the published security testing policy of a hosting or cloud provider you use. Write down the date you read it and three things it prohibits.",
		},
		Quiz: []Question{
			{"Who can sign an authorisation letter for a test of a server?", []string{"Any user who has a login on it", "The tester", "Someone with authority over that system, such as its owner or the owner's delegate", "The vendor of the scanning tool"}, 2, "Authority over the system is what counts. Having a login, or having the tool, grants nothing."},
			{"A customer's website sits behind another company's content delivery network. What can the customer authorise?", []string{"Only what the customer controls; the other company needs its own permission or stays out of scope", "Testing of the whole delivery network", "Nothing at all", "Anything, because the customer pays for the service"}, 0, "Each third party has to give its own permission. A customer cannot give away rights over someone else's systems."},
			{"Which of these is a stop condition?", []string{"The scan finishes early", "The test window opens", "The report has no critical findings", "Personal or payment data appears in the output"}, 3, "Stop conditions are events that make the tester stop and call, such as sensitive data on screen, a failing service or signs of an earlier intrusion."},
			{"Why does a cloud provider's testing policy matter when the customer has already agreed to the test?", []string{"It does not matter", "The server runs on the provider's infrastructure, so the provider's rules bind the test as well", "Only because the provider charges for tests", "Because the provider signs the report"}, 1, "The customer controls the workload, not the platform. Providers publish rules, for example prohibiting denial of service testing."},
			{"What should the data handling section state?", []string{"The tester's favourite tools", "The names of every employee", "The price of the engagement", "Where evidence is stored, who can read it, how it is sent, how long it is kept and how it is deleted"}, 3, "Evidence can hold account names and secrets. Storage, access, transfer, retention and deletion are decided before the test."},
			{"OpenVAPT only assesses the machine it runs on. Is a rules of engagement document still useful?", []string{"No, the scope is fixed in code", "Yes: you still need the right to run it there, a window, contacts and data rules", "Only on cloud servers", "Only when the scan finds something"}, 1, "A fixed scope limits what the tool touches. Permission, timing, contacts and what happens to the report are still decisions for people."},
		},
		Refs: []Ref{
			refNIST115,
			{"Penetration Testing Execution Standard (PTES), Pre-engagement Interactions", "https://pentest-standard.readthedocs.io/en/latest/preengagement_interactions.html"},
			{"ISECOM, OSSTMM 3 (security testing methodology manual, version 3)", "https://www.isecom.org/OSSTMM.3.pdf"},
			{"Amazon Web Services, Penetration Testing policy (one provider's example)", "https://aws.amazon.com/security/penetration-testing/"},
		},
	},
	{
		ID: "F5", Title: "Threat Modelling and Attack Surface Mapping", Level: Foundation, Minutes: 30,
		Prereqs: []string{"F1", "F3"},
		Summary: "How to reason about what could go wrong before it does. It covers assets, trust boundaries, data flows, STRIDE, the attack surface a host really exposes, and how to rank threats.",
		Objectives: []string{
			"Draw a data-flow diagram of a small web host and mark its trust boundaries.",
			"Apply the six STRIDE categories to a LAMP host and name a control for each.",
			"Map a host's attack surface from its listening sockets and firewall rules.",
			"Use MITRE ATT&CK technique names as a shared vocabulary for threats.",
			"Rank threats by likelihood and impact, and state the residual risk.",
		},
		Sections: []Section{
			{"Four Questions", []string{
				"Threat modelling is structured thinking about what could go wrong before it does. The OWASP Threat Modeling Cheat Sheet frames it as four questions. What are we working on? What can go wrong? What are we going to do about it? Did we do a good enough job?",
				"A vulnerability scan answers a narrower question: which known weaknesses are present now. A threat model tells you which of those matter most. It also shows what no scanner can see, such as a missing control or a design that trusts the wrong party.",
			}},
			{"Assets, Trust Boundaries and Data Flows", []string{
				"Start with the assets from module F1: customer records, credentials, the service itself. Then draw how data moves. A data-flow diagram has five kinds of element. External entities are people and systems outside your control. Processes are running programs. Data stores hold data at rest. Data flows are the arrows between them. Trust boundaries are the lines where the level of trust changes.",
				"Take a LAMP host: Linux, Apache, MySQL and PHP. A browser sends requests to Apache. Apache hands them to PHP. PHP reads and writes MySQL. An administrator logs in over SSH. A nightly job copies a backup elsewhere. That is five flows and at least four boundaries: internet to host, web server to application, application to database, and ordinary user to root.",
				"Threats gather at boundaries. Every arrow that crosses one deserves a question about who is on the other side and how the host knows.",
			}},
			{"STRIDE on a LAMP Host", []string{
				"STRIDE is a checklist of six threat categories. Spoofing is pretending to be someone else. Tampering is changing data or code. Repudiation is denying an action because nothing recorded it. Information disclosure is exposing data. Denial of service is making the system unavailable. Elevation of privilege is gaining rights you were not given.",
				"Apply each one to the LAMP host. Spoofing: an attacker guesses an SSH password, which is why HOST-SSH-002 prefers keys. Tampering: a web folder writable by every account lets one user change the code another user runs. Repudiation: with no audit daemon running, nobody can show who changed a file (HOST-LOG-002).",
				"Information disclosure: an environment file or backup left in the web root hands out the database password (the WEB-EXP checks). Denial of service: a server with no request limits can be tied up by slow clients, which module P25 covers. Elevation of privilege: an unexpected set-user-ID program is a door from an ordinary account to root (HOST-FS-016).",
				"STRIDE does not find everything. It makes sure you asked each kind of question at each boundary.",
			}},
			{"Attack Surface From Sockets and Firewall", []string{
				"The attack surface is every point where an outsider can interact with the system. On a host the first map comes from two facts: what is listening and what the firewall allows. NET-LSN-001 lists every listening TCP and UDP port and whether it is bound to loopback or to all interfaces. NET-FW-006 sets that list against the firewall rules.",
				"A database bound to 127.0.0.1 is not part of the network attack surface. The same database bound to every interface is, unless a firewall rule stops it (NET-DB-001). Each reachable socket is an entry on the diagram with a question: who is supposed to connect, and what stops everyone else?",
				"Sockets are not the whole surface. Accounts that can log in, scheduled jobs, uploaded files, package repositories and administrators' laptops are entry points too. List them beside the sockets.",
			}},
			{"ATT&CK as a Vocabulary", []string{
				"MITRE ATT&CK is a public knowledge base of adversary behaviour seen in real intrusions. It groups techniques under tactics, which are the attacker's goals at each stage. Each technique has an identifier, so teams can talk about the same thing without ambiguity.",
				"For the LAMP host, the model might name T1110 Brute Force against SSH and T1190 Exploit Public-Facing Application against the website. It might add T1078 Valid Accounts for a stolen password. After a foothold it might name T1574.007, path interception through the PATH variable. It might end with T1070 Indicator Removal, which is why logs are forwarded off the host.",
				"Use ATT&CK to name what a threat does, not to predict who will do it. A technique name next to each threat makes the later link to detections and controls much easier.",
			}},
			{"Ranking Threats", []string{
				"A model with forty threats and no order helps nobody. Rank each threat by likelihood and impact, using a simple scale such as low, medium and high. Likelihood rises when the entry point is reachable from the internet, needs no login and is commonly attacked. Impact rises with the value of the asset behind it.",
				"Then decide a response for each one: reduce it with a control, avoid it by removing the feature, transfer it, or accept it with a named owner. What is left after the controls is the residual risk. Write it down. A model that admits its residual risk is more useful than one that pretends there is none.",
			}},
			{"Worked Example: OpenVAPT's Own Threat Model", []string{
				"The repository contains a threat model of the tool itself, in docs/THREAT_MODEL.md. The system under study is a binary that often runs as root on a production server. The file is a STRIDE table with four columns: threat, example, mitigation and where the mitigation lives in the code.",
				"Under spoofing, a host name could be made to point somewhere else. The mitigation is that only literal loopback addresses are accepted and names are never resolved. Under tampering, a modified binary could be distributed. The mitigations are published checksums, a Sigstore signature bundle and build provenance, which module P28 uses as its lab.",
				"Under information disclosure, secrets could be copied into evidence, so evidence is redacted. Under denial of service, a scan could overload a busy server, so file walks, response sizes and run times are bounded. Under elevation of privilege, a check could run arbitrary commands as root, so there is an exact allow-list of commands.",
				"The file ends with residual risks. A user may modify the code, and a check may be wrong. That last section is the lesson: a threat model is a list of decisions, including what is not solved.",
			}},
			{"In Summary", []string{
				"Draw the data flows and mark where trust changes. Ask the six STRIDE questions at each boundary. Map the attack surface from listening sockets, firewall rules, accounts and jobs. Name threats with ATT&CK, rank them by likelihood and impact, and record the residual risk.",
			}},
		},
		KeyTerms:      []string{"Asset", "Attack Surface", "Threat", "Threat Model", "STRIDE", "Trust Boundary", "Data-Flow Diagram", "MITRE ATT&CK"},
		RelatedChecks: []string{"NET-LSN-001", "NET-FW-006", "NET-DB-001", "HOST-SSH-002", "HOST-LOG-002", "HOST-FS-016"},
		Lab: []string{
			"Run: openvapt demo --only NET-LSN-001,NET-FW-006 --out f5 and list every socket the simulated server exposes beyond loopback.",
			"Draw a data-flow diagram of the simulated server on paper: external entities, processes, data stores, flows and trust boundaries. Mark each exposed socket from step 1 on it.",
			"Write a STRIDE table for the diagram with one threat per category. For each threat, name an OpenVAPT check that would notice a missing control, or write none.",
			"Read docs/THREAT_MODEL.md. Pick one row, open the folder named in its last column and find the code or test that implements the mitigation.",
		},
		Quiz: []Question{
			{"What is a trust boundary in a data-flow diagram?", []string{"The edge of the paper", "A line where the level of trust changes, such as between the internet and the host", "A firewall product", "The list of administrators"}, 1, "Trust boundaries mark where data moves between parties trusted to different degrees. Threats gather there."},
			{"Which STRIDE category covers a user denying an action because nothing recorded it?", []string{"Spoofing", "Tampering", "Repudiation", "Elevation of privilege"}, 2, "Repudiation is answered by logging and audit trails. Without them nobody can show who did what."},
			{"MySQL listens on 127.0.0.1 only. Is it part of the network attack surface?", []string{"Yes, every listening port is", "Only if a firewall is installed", "Only on weekdays", "No, it is reachable only from the machine itself"}, 3, "A loopback-only socket cannot be reached from other machines. It can still be reached by anything running on the host."},
			{"What is MITRE ATT&CK best used for in a threat model?", []string{"Naming adversary techniques with shared identifiers", "Predicting which group will attack", "Scoring severity from 0 to 10", "Replacing the data-flow diagram"}, 0, "ATT&CK is a vocabulary of techniques seen in real intrusions. It names behaviour; it does not predict attackers or score severity."},
			{"After controls are chosen, what is the risk that remains called?", []string{"Residual risk", "Inherent trust", "Scope creep", "False negative"}, 0, "Residual risk is what is left after mitigation. A useful model writes it down with an owner."},
			{"What does OpenVAPT's own threat model list under tampering for a distributed binary?", []string{"Nothing", "A password on the download", "A faster download server", "Checksums, a signature bundle and build provenance"}, 3, "docs/THREAT_MODEL.md lists published checksums, a Sigstore bundle and attested provenance as mitigations for a modified binary."},
		},
		Refs: []Ref{
			{"OWASP Threat Modeling Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html"},
			refATTACK,
			{"NIST SP 800-30 Rev. 1, Guide for Conducting Risk Assessments", "https://csrc.nist.gov/pubs/sp/800/30/r1/final"},
			refNIST115,
		},
	},
	{
		ID: "P26", Title: "Prioritisation With CVSS v4.0, EPSS, KEV and SSVC", Level: Practitioner, Minutes: 35,
		Prereqs: []string{"F3", "P10"},
		Summary: "How to turn a long list of known vulnerabilities into an ordered queue. It covers what CVSS v4.0 changed, what EPSS and the KEV catalogue add, and how SSVC turns signals into decisions.",
		Objectives: []string{
			"Name the four CVSS v4.0 metric groups and explain the labels CVSS-B, CVSS-BT, CVSS-BE and CVSS-BTE.",
			"Read a CVSS v3.1 and a CVSS v4.0 vector side by side and explain the differences.",
			"Explain what an EPSS probability and percentile mean, and what they do not mean.",
			"Use the CISA KEV catalogue and an SSVC decision tree to order remediation.",
			"Build a remediation queue and choose service level metrics for it.",
		},
		Sections: []Section{
			{"Why Severity Alone Is a Poor Queue", []string{
				"Module F3 taught how to read a CVSS score. Module P10 taught how installed software is matched to advisories. The result on a real server is often hundreds of matches, many rated High. A base score describes how bad a flaw could be in general. It does not say whether anyone is using it, or whether your system is reachable.",
				"Three more signals help. Threat evidence says whether exploitation has been seen. A probability says how likely exploitation is soon. A decision model turns those signals, plus your own context, into an action. This module covers one public source for each.",
			}},
			{"CVSS v4.0 Metric Groups and Names", []string{
				"CVSS v4.0 has four metric groups: Base, Threat, Environmental and Supplemental. Base metrics describe the flaw itself. The Threat group has one metric, Exploit Maturity, with the values Attacked, Proof-of-Concept and Unreported. Environmental metrics let you adjust for your own system. Supplemental metrics add context, such as Automatable and Recovery, and do not change the score.",
				"The Base group now has eleven metrics. The exploitability ones are Attack Vector (AV), Attack Complexity (AC), Attack Requirements (AT), Privileges Required (PR) and User Interaction (UI). Impact is given twice. VC, VI and VA are the impact on the vulnerable system. SC, SI and SA are the impact on subsequent systems.",
				"A score has to say which groups went into it. CVSS-B uses Base metrics only. CVSS-BT adds Threat. CVSS-BE adds Environmental. CVSS-BTE uses all three. Most published scores are CVSS-B. Adding the Threat and Environmental groups is the consumer's job, and it is where a score starts to describe your risk.",
			}},
			{"v3.1 and v4.0 Side by Side", []string{
				"Both versions score from 0.0 to 10.0 and share the rating bands: Low 0.1 to 3.9, Medium 4.0 to 6.9, High 7.0 to 8.9 and Critical 9.0 to 10.0. A v3.1 vector starts with CVSS:3.1 and a v4.0 vector starts with CVSS:4.0. A full v4.0 base vector looks like CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N.",
				"Version 3.1 had a Scope metric, S. Version 4.0 has no Scope metric. It separates vulnerable-system impact from subsequent-system impact instead. Version 3.1 called its second group Temporal. Version 4.0 calls it Threat and keeps only Exploit Maturity in it. Attack Requirements is new in v4.0.",
				"The same flaw can get different numbers under the two versions. Never mix them in one queue without a label. OpenVAPT's own checks carry CVSS v3.1 vectors, and each report says so. Advisory data may carry either version, so read the prefix of the vector before you compare.",
			}},
			{"EPSS: Probability and Percentile", []string{
				"The Exploit Prediction Scoring System, EPSS, is published by FIRST. It is a data-driven model. For each published CVE it estimates the probability of exploitation in the wild in the next 30 days. The score runs from 0 to 1, so 0.05 means an estimated five percent chance.",
				"EPSS also publishes a percentile, which ranks a CVE against all the other scored CVEs. Most CVEs have a very low probability, so a score that looks small can still sit in a high percentile. Read both numbers.",
				"EPSS says nothing about impact, and nothing about your system. A low score is not evidence that a flaw cannot be exploited. Scores change as new data arrives, so record the date with the number. Use EPSS beside CVSS, not instead of it.",
			}},
			{"KEV: Evidence of Exploitation", []string{
				"The CISA Known Exploited Vulnerabilities catalogue lists flaws with reliable evidence of exploitation in the wild. An entry needs three things: an assigned CVE identifier, that evidence of active exploitation, and a clear remediation action such as a vendor update. A United States directive binds federal civilian agencies to fix KEV entries by set dates. CISA recommends that every organisation, anywhere, uses the catalogue as an input to prioritisation.",
				"KEV is a floor, not a full list. Absence from it does not mean a flaw is unused. HOST-CVE-002 reports installed packages with KEV-listed vulnerabilities from the offline snapshot. HOST-CVE-003 reports when that snapshot is old or is test data, because an old snapshot cannot know about last week's additions.",
			}},
			{"SSVC: From Scores to Decisions", []string{
				"Stakeholder-Specific Vulnerability Categorization, SSVC, replaces a single number with a decision tree. It was created by the Software Engineering Institute at Carnegie Mellon University, working with CISA. You answer a few questions, called decision points, and the tree gives an action.",
				"The tree that CISA uses asks about exploitation status, technical impact, whether exploitation is automatable, mission prevalence and public well-being impact. Its outcomes are Track, Track*, Attend and Act. The deployer tree published by CERT/CC asks about exploitation, system exposure, automatability and human impact. Its outcomes are Defer, Scheduled, Out-of-Cycle and Immediate.",
				"The strength of SSVC is that the output is an action with a recorded reason. Two people who answer the same questions reach the same decision. KEV answers the exploitation question, EPSS informs it, and your own inventory answers exposure.",
			}},
			{"Worked Example: Building a Remediation Queue", []string{
				"A scan of one web server returns four known vulnerabilities. Finding A is a library flaw with a High score, listed in KEV, on the public website. Finding B has a Critical score and a low EPSS probability, in a service bound to loopback. Finding C is rated Medium, with a high EPSS percentile, on the public website. Finding D is a local kernel flaw rated High, with no exploitation evidence, on a host with one administrator.",
				"Sorted by base score the order would be B, A, D, C. Walk the deployer tree instead. A has active exploitation and open exposure, so it is Immediate. C is exposed and likely to be attacked soon, so it is Out-of-Cycle. B is severe but not reachable from the network, so it is Scheduled with a short date. D waits for the regular maintenance window.",
				"The queue is A, C, B, D, and each line carries its reason. That reason is what you show when someone asks why a Critical finding was not fixed first.",
			}},
			{"Service Level Metrics", []string{
				"A queue needs target times. Set one per decision class, for example hours for Immediate and the next maintenance cycle for Scheduled. The numbers are your organisation's policy. No single public standard sets them for everyone.",
				"Then measure. Useful measures are the mean time to remediate per class, the share of items fixed inside the target, and the age of the oldest open KEV item. Add the age of the vulnerability snapshot, because every other number depends on it. Module A10 covers these measures in depth.",
			}},
			{"In Summary", []string{
				"A base score is where prioritisation starts, not where it ends. CVSS v4.0 names which metric groups a score used. EPSS estimates the chance of exploitation in the next 30 days. KEV records exploitation that has been seen. SSVC turns those signals and your exposure into an action with a reason.",
			}},
		},
		KeyTerms:      []string{"CVSS", "EPSS", "KEV", "SSVC", "Exploit Maturity", "Remediation Queue", "Known Exploited Vulnerability"},
		RelatedChecks: []string{"HOST-CVE-", "WEB-CVE-"},
		Lab: []string{
			"Run: openvapt vulndb and write down the snapshot date and whether it is test data. Explain what that date means for KEV information, and note that the snapshot carries no EPSS data.",
			"Run: openvapt demo --only HOST-CVE-,WEB-CVE- --out p26 and list each reported vulnerability with its severity, whether it is marked as known exploited, and whether the affected software is reachable from the network.",
			"Run: openvapt explain HOST-CVE-002 and then: openvapt explain HOST-CVE-003 . Say in one sentence each why they are separate checks.",
			"Walk three of the findings from step 2 through the deployer decision points (exploitation, system exposure, automatable, human impact). Write the outcome and the reason for each, then order the queue.",
			"Take the CVSS v3.1 vector of one OpenVAPT check and write a CVSS v4.0 base vector for the same weakness by hand. Note which metric had no v3.1 equivalent.",
		},
		Quiz: []Question{
			{"What does the label CVSS-BT tell you?", []string{"The score used Base and Threat metrics", "The score is a beta version", "The score used Base and Temporal metrics from v3.1", "The score was produced by a vendor"}, 0, "CVSS v4.0 names the metric groups used: B for Base only, BT for Base and Threat, BE for Base and Environmental, BTE for all three."},
			{"Which metric exists in CVSS v3.1 but not as a metric in CVSS v4.0?", []string{"Attack Vector", "Scope", "Privileges Required", "User Interaction"}, 1, "Version 4.0 has no Scope metric. It reports impact on the vulnerable system and on subsequent systems separately."},
			{"An EPSS score of 0.05 means:", []string{"The flaw has a severity of 0.05 out of 10", "The flaw cannot be exploited", "Five percent of servers are affected", "An estimated five percent probability of exploitation in the wild in the next 30 days"}, 3, "EPSS is a probability from 0 to 1 over a 30-day window. It says nothing about impact or about your system."},
			{"A vulnerability is not in the KEV catalogue. What can you conclude?", []string{"It is not being exploited anywhere", "It has no CVE identifier", "Only that it does not currently meet the catalogue's criteria; it may still be exploited", "It does not need fixing"}, 2, "KEV is a floor. An entry needs a CVE identifier, reliable evidence of exploitation and a clear remediation action."},
			{"What does an SSVC decision tree produce?", []string{"An action, such as Scheduled or Immediate, with the reasons that led to it", "A number from 0 to 10", "A list of exploits", "A new CVE identifier"}, 0, "SSVC replaces a single score with a decision reached by answering stated decision points."},
			{"A Critical flaw sits in a service bound to loopback. A Medium flaw with a high EPSS percentile sits on the public website. Which usually comes first?", []string{"The Critical one, always", "Neither needs fixing", "The Medium one, because it is exposed and likely to be attacked soon", "Whichever has the lower CVE number"}, 2, "Exposure and likelihood change the order. The Critical flaw still gets a date; it does not get the first slot."},
		},
		Refs: []Ref{
			refCVSS4,
			refCVSS,
			{"FIRST, Exploit Prediction Scoring System (EPSS)", "https://www.first.org/epss/"},
			refKEV,
			{"CISA, Stakeholder-Specific Vulnerability Categorization (SSVC)", "https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc"},
			{"CERT/CC, SSVC: Stakeholder-Specific Vulnerability Categorization (GitHub repository)", "https://github.com/CERTCC/SSVC"},
		},
	},
	{
		ID: "P27", Title: "Exposure Management and CTEM", Level: Practitioner, Minutes: 30,
		Prereqs: []string{"P3", "P10", "P26"},
		Summary: "How single scans become a continuous programme: scope, discover, prioritise, validate and mobilise. It needs an asset inventory, a baseline, a cadence and an honest view of what one host cannot show.",
		Objectives: []string{
			"Describe the five stages of continuous threat exposure management.",
			"Explain why an asset inventory comes before any assessment.",
			"Contrast the internal view of a host with the external view of it.",
			"Use a baseline, openvapt scan --baseline and openvapt diff to detect drift.",
			"State the limits of a single-host tool inside an exposure programme.",
		},
		Sections: []Section{
			{"From Scans to a Programme", []string{
				"A scan is a photograph. The server changes the next day: a package is installed, a port is opened for a test, a rule is relaxed. Exposure management treats assessment as a cycle that never finishes.",
				"Continuous threat exposure management, CTEM, is a programme model introduced by the analyst firm Gartner. It has five stages: scoping, discovery, prioritisation, validation and mobilisation. The word exposure is deliberately wider than vulnerability. It covers missing patches, misconfiguration, services reachable by mistake, weak identity settings and forgotten systems.",
			}},
			{"Scope and Discover", []string{
				"Scoping decides which business services the cycle covers and who owns them. It is the programme-level version of the scope in module F4. Start narrow, with the services whose failure would hurt most.",
				"Discovery needs an inventory. The CIS Controls v8.1 put inventory of enterprise assets and of software first, as Controls 1 and 2. You cannot assess a server nobody knows about. On one host, discovery means the installed packages, the listening sockets (NET-LSN-001), the web roots, the containers and the accounts.",
				"Discovery always finds more than the scope listed. That is the point. Each surprise is either added to the inventory with an owner or removed from the network.",
			}},
			{"Internal and External View", []string{
				"The internal view is what you see from inside the host: configuration files, permissions, package versions and local sockets. This is the view OpenVAPT has. It is detailed and it finds a weak setting before anyone outside can.",
				"The external view is what an outsider sees: DNS names, certificates, and the ports that answer from the internet. NET-FW-006 estimates reachability from the host's own firewall rules. It cannot see a cloud firewall, a load balancer or a forgotten DNS record. Only an authorised external assessment confirms the outside view.",
				"Compare the two. A port the inside view calls blocked that answers from outside is a finding. So is a service the outside view shows that is in nobody's inventory.",
			}},
			{"Prioritise, Validate and Mobilise", []string{
				"Prioritisation is module P26: exploitation evidence, probability, exposure and impact, turned into a queue. Validation asks whether an exposure is real and whether existing controls would stop or detect it. Some validation is read-only, such as confirming that a port is reachable or that a log line arrives. Validation by exploitation is a penetration test and needs its own rules of engagement.",
				"Mobilisation is where programmes stall. A finding needs an owner, a ticket and a date. An accepted risk needs a reason and an expiry. OpenVAPT's suppression file records exactly those two things, and a suppressed finding stays visible in the report. A fix is not done until a re-scan shows it.",
			}},
			{"Cadence, Baselines and Drift", []string{
				"Choose a cadence and keep it: for example a scheduled scan every week, and another after every planned change. NIST SP 800-137 describes this as continuous monitoring, with frequencies chosen by risk.",
				"A baseline is a report you accept as the known state. openvapt scan --baseline old/report.json compares a new scan with it as it runs. openvapt diff old.json new.json compares any two reports and lists what was fixed and what is new. From v0.2.0-alpha.3, only a check that failed before and passes now counts as fixed, and one that could not be read this time is listed as Not Confirmed. Older versions can list it as Fixed. Drift is any change between baselines that nobody planned. A new listening port or a new failed check after a quiet week deserves a question.",
				"Record the date of the vulnerability snapshot with each baseline. Two reports built on different snapshots can differ without the host changing at all.",
			}},
			{"Worked Example: Four Weeks on One Host", []string{
				"In week one a web server is scanned and the report is accepted as the baseline, with fourteen failed checks. In week two the team fixes six of them. The diff shows six fixed and none new. The new report becomes the baseline.",
				"In week three the diff shows one new failure. A developer started an application on port 8080 bound to every interface, and NET-APP-002 reports it. Nobody had planned it. The port is closed the same day and the change is recorded. In week four a new snapshot adds two known vulnerabilities, although nothing on the host changed.",
				"Each week had a different lesson: progress, drift and new information. Without the baseline, all three would have looked like one long list.",
			}},
			{"Limits of a Single-Host Tool", []string{
				"OpenVAPT sees one machine from the inside. It does not see other hosts, cloud control settings, DNS, the identity provider, hosted applications or people. A clean report for one server says nothing about the server next to it.",
				"An exposure programme therefore needs a coverage number: assets assessed divided by assets in the inventory. The hosts that were never scanned are usually where the worst exposure sits. Use the single-host report as one input among several, and say so in the summary.",
			}},
			{"In Summary", []string{
				"Exposure management is a cycle: scope, discover, prioritise, validate and mobilise. Keep an inventory, a baseline and a cadence. Compare reports to find drift. Combine the inside view with an authorised outside view, and state what a single-host tool cannot see.",
			}},
		},
		KeyTerms:      []string{"CTEM", "Exposure", "Asset Inventory", "Baseline", "Drift", "Attack Surface"},
		RelatedChecks: []string{"NET-LSN-001", "NET-FW-", "NET-APP-002", "HOST-CVE-003", "HOST-PKG-001"},
		Lab: []string{
			"Run: openvapt demo --lab vulnerable --out p27a and accept its report as the baseline. Count the failed checks.",
			"Run: openvapt demo --lab hardened --baseline p27a/report.json --out p27b and read how the new report marks what changed.",
			"Run: openvapt diff p27a/report.json p27b/report.json and read its headings: Fixed, New and Still Open. From v0.2.0-alpha.3, a scan that could not decide a check lists it under Not Confirmed instead of Fixed. Say what each list means for the next scan.",
			"Write a cadence for a server you are responsible for: how often, after which events, who reads the diff and where baselines are kept.",
			"List five kinds of exposure for that server that a tool running on the host cannot see, and name who could check each one.",
		},
		Quiz: []Question{
			{"Which list gives the five CTEM stages in order?", []string{"Plan, scan, patch, report, close", "Design, build, test, deploy, monitor", "Identify, protect, detect, respond, recover", "Scoping, discovery, prioritisation, validation, mobilisation"}, 3, "CTEM runs scoping, discovery, prioritisation, validation and mobilisation as a repeating cycle."},
			{"Why does discovery depend on an asset inventory?", []string{"You cannot assess or own a system nobody knows exists", "Inventories are required by every law", "Scanners need a licence per asset", "Inventories replace scanning"}, 0, "Unknown systems are never scanned, patched or owned. Discovery either adds them to the inventory or removes them."},
			{"What does openvapt diff old.json new.json show?", []string{"The source code changes between versions", "What was fixed and what is new between two reports", "The difference between two servers on the network", "Which users logged in"}, 1, "It compares two reports from the same machine, so progress and drift are visible."},
			{"A new listening port appears between two weekly scans and nobody planned it. What is that called?", []string{"A false positive", "A baseline", "Drift", "Mobilisation"}, 2, "Drift is unplanned change against the accepted baseline. It needs an explanation or a fix."},
			{"NET-FW-006 says a port is blocked by the host firewall. An authorised outside scan shows it answering. What is the right reading?", []string{"The outside scan is wrong", "The two views differ, which is itself a finding to investigate", "The host firewall is always right", "Nothing needs doing"}, 1, "The host sees its own rules. Network devices and cloud settings can change what the outside sees. The difference is the finding."},
			{"One server has a clean report. What does that say about the organisation's exposure?", []string{"The organisation is fully covered", "No further scans are needed", "Every other server is the same", "Very little: coverage is assets assessed divided by assets in the inventory"}, 3, "A single-host tool reports on one host. The unscanned hosts are part of the exposure."},
		},
		Refs: []Ref{
			{"NIST SP 800-137, Information Security Continuous Monitoring (ISCM) for Federal Information Systems and Organizations", "https://csrc.nist.gov/pubs/sp/800/137/final"},
			{"NIST SP 800-40 Rev. 4, Guide to Enterprise Patch Management Planning", "https://csrc.nist.gov/pubs/sp/800/40/r4/final"},
			refCISControls81,
			refKEV,
		},
	},
}

var governanceRiskTerms = map[string]string{
	"Authorisation Letter": "A signed document from someone with authority over a system that permits a named tester to assess named targets, in a stated way, between stated dates.",
	"Test Window":          "The agreed dates and times, in a named time zone, during which assessment work may take place.",
	"Stop Condition":       "An event agreed in advance that makes a tester stop and call the contact, such as a failing service, personal data in output or signs of an earlier intrusion.",
	"Data Retention":       "The rule for how long evidence and reports are kept, where, and how they are deleted afterwards.",
	"Threat Model":         "A structured description of a system, what could go wrong with it, what is done about each threat and what risk remains.",
	"STRIDE":               "A checklist of six threat categories: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege.",
	"Trust Boundary":       "A line in a system diagram where the level of trust changes, for example between the internet and a host or between a user and root.",
	"Data-Flow Diagram":    "A drawing of a system as external entities, processes, data stores and the data flows between them, with trust boundaries marked.",
	"MITRE ATT&CK":         "A public knowledge base of adversary tactics and techniques seen in real intrusions, each with an identifier, used as a shared vocabulary.",
	"EPSS":                 "Exploit Prediction Scoring System: a model published by FIRST that estimates the probability, from 0 to 1, that a CVE will be exploited in the wild in the next 30 days.",
	"KEV":                  "The Known Exploited Vulnerabilities catalogue kept by CISA: vulnerabilities with a CVE identifier, reliable evidence of exploitation and a clear remediation action.",
	"SSVC":                 "Stakeholder-Specific Vulnerability Categorization: a decision-tree method that turns exploitation, exposure and impact into an action such as Scheduled or Immediate.",
	"Exploit Maturity":     "The CVSS v4.0 Threat metric that records whether a vulnerability is being attacked, has a proof of concept, or has no reported exploitation.",
	"Remediation Queue":    "The ordered list of findings to fix, with an owner, a target date and the reason for each position.",
	"CTEM":                 "Continuous threat exposure management: a repeating programme of scoping, discovery, prioritisation, validation and mobilisation.",
	"Exposure":             "Any condition that gives an attacker an opening, including missing patches, misconfiguration, reachable services, weak identity settings and forgotten systems.",
	"Asset Inventory":      "The maintained list of the systems, software and services an organisation runs, each with an owner.",
	"Drift":                "Unplanned change in a system's configuration or exposure compared with its accepted baseline.",
}

func init() {
	Modules = append(Modules, governanceRisk...)
	addGlossary(governanceRiskTerms)
	// The semester course must teach every module.
	if c := CourseByID("semester-14"); c != nil {
		for i := range c.Sessions {
			switch c.Sessions[i].Week {
			case 2:
				c.Sessions[i].Modules = append(c.Sessions[i].Modules, "F4")
			case 3:
				c.Sessions[i].Modules = append(c.Sessions[i].Modules, "F5")
			case 12:
				c.Sessions[i].Modules = append(c.Sessions[i].Modules, "P26", "P27")
			}
		}
	}
}
