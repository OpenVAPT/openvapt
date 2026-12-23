package main

// compareChecked is the day every row in compareTools was read on the maker's
// own pages. Change it only after reading all of them again.
const compareChecked = "23 December 2026"

// CompareTool is one row of the comparison page. A field the maker's pages do
// not answer says notStated: it is never filled from memory.
type CompareTool struct {
	Name, Note                                   string // Note is a former or fuller name
	Best, Focus, Targets, Method, CIS, Out, Cost string
	Links                                        []CompareLink
}

// CompareLink is a page a row was read from.
type CompareLink struct{ Label, URL string }

const notStated = "Not stated on the pages we read"

// compareSelf is OpenVAPT's own row.
var compareSelf = CompareTool{
	Name: "OpenVAPT", Best: "Learning how a VA tool works; checking your own Linux server",
	Focus:   "Read-only server, network-exposure and local website checks, each documented and cited to its source",
	Targets: "Only the Linux machine it runs on",
	Method:  "Reads files and settings, runs read-only commands and sends ordinary requests to its own local websites and TLS handshakes to local websites and services. No exploit code",
	CIS:     "Checks map to CIS Controls v8.1. It does not score CIS Benchmarks",
	Out:     "HTML, JSON, SARIF, Markdown, CSV, JUnit, CycloneDX package list",
	Cost:    "Free, for own use only. OpenVAPT Source-Available Licence 1.3",
}

// CompareGroup is a table of tools under one heading.
type CompareGroup struct {
	Title string
	Tools []CompareTool
}

func compareGroups() []CompareGroup {
	return []CompareGroup{
		{"Free Tools", []CompareTool{
			{Name: "Lynis", Best: "In-depth host hardening audits",
				Focus: "Host security auditing and hardening suggestions", Targets: "The Unix, Linux or macOS machine it runs on",
				Method: "Audits the system from the inside", CIS: "Uses CIS Benchmarks as a source",
				Out: "A log file and a report data file", Cost: "Free, GPL-3.0. Paid enterprise suite",
				Links: []CompareLink{{"Product Page", "https://cisofy.com/lynis/"}, {"Source Code", "https://github.com/CISOfy/lynis"}}},
			{Name: "OpenSCAP", Best: "Formal compliance baselines",
				Focus: "Compliance scanning against SCAP security policies and benchmarks", Targets: "Local hosts, and remote hosts over SSH",
				Method: "Evaluates the system against a policy. Some policies include automatic fixes", CIS: "Yes, through policy content",
				Out: "HTML, XCCDF", Cost: "Free, LGPL-2.1",
				Links: []CompareLink{{"User Manual", "https://static.open-scap.org/openscap-1.3/oscap_user_manual.html"}, {"Security Policies", "https://www.open-scap.org/security-policies/"}, {"Policy Content", "https://github.com/ComplianceAsCode/content"}, {"Source Code", "https://github.com/OpenSCAP/openscap"}}},
			{Name: "OpenVAS", Note: "Greenbone Community Edition", Best: "Authorised network-wide vulnerability scanning",
				Focus: "Network vulnerability scanning with a large test feed", Targets: "Remote hosts and networks",
				Method: "Runs vulnerability tests against the targets", CIS: "Only in the paid enterprise feed",
				Out: notStated, Cost: "Free, GPL family. Paid enterprise products",
				Links: []CompareLink{{"Documentation", "https://greenbone.github.io/docs/latest/background.html"}, {"Feed Comparison", "https://www.greenbone.net/en/feed-comparison/"}, {"Source Code", "https://github.com/greenbone/openvas-scanner"}}},
			{Name: "Nuclei", Best: "Custom detection templates at scale",
				Focus: "Fast template-based scanning", Targets: "Remote hosts, URLs, services, web apps, APIs, DNS and cloud settings",
				Method: "Sends requests from templates, with optional fuzzing", CIS: notStated,
				Out: "JSON, JSONL, Markdown, SARIF, CSV, PDF", Cost: "Free, MIT. Cloud service with free and paid editions",
				Links: []CompareLink{{"Source Code", "https://github.com/projectdiscovery/nuclei"}, {"Documentation", "https://docs.projectdiscovery.io/"}}},
			{Name: "Trivy", Best: "Software supply chain and container security",
				Focus: "Vulnerabilities and misconfigurations in containers, filesystems and IaC", Targets: "Images, filesystems, repositories, VM images, Kubernetes clusters",
				Method: "Analyses packages and files", CIS: "Yes, for images and Kubernetes (marked experimental)",
				Out: "Table, JSON, SARIF, SBOM, HTML and JUnit templates", Cost: "Free, Apache-2.0",
				Links: []CompareLink{{"Targets", "https://trivy.dev/docs/latest/"}, {"Reporting", "https://trivy.dev/docs/latest/configuration/reporting/"}, {"Compliance", "https://trivy.dev/docs/latest/compliance/compliance/"}, {"Source Code", "https://github.com/aquasecurity/trivy"}}},
			{Name: "ZAP", Note: "Zed Attack Proxy, formerly OWASP ZAP", Best: "Authorised web application testing",
				Focus: "Web application security testing, including active scanning", Targets: "Web applications",
				Method: "Active scanning sends known attacks to the target, as its documentation explains", CIS: notStated,
				Out: "HTML, JSON, Markdown, PDF, XML, SARIF", Cost: "Free, Apache-2.0",
				Links: []CompareLink{{"Active Scan", "https://www.zaproxy.org/docs/desktop/start/features/ascan/"}, {"Reports", "https://www.zaproxy.org/docs/desktop/addons/report-generation/"}, {"Ownership", "https://www.zaproxy.org/docs/zap-ownership/"}, {"Source Code", "https://github.com/zaproxy/zaproxy"}}},
			{Name: "Wazuh", Best: "Continuous monitoring of many machines",
				Focus: "Security monitoring with vulnerability detection and configuration assessment", Targets: "Machines with its agent, cloud accounts, containers",
				Method: "An agent on each machine reports to a server", CIS: "Yes, most built-in policies are based on them",
				Out: "Dashboards and reports in its web interface", Cost: "Free, GPL-2.0 and AGPL-3.0 parts. Hosted cloud service with a free trial",
				Links: []CompareLink{{"Product Page", "https://wazuh.com/"}, {"Configuration Assessment", "https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/index.html"}, {"Vulnerability Detection", "https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/index.html"}, {"Source Code", "https://github.com/wazuh/wazuh"}}},
		}},
		{"Commercial Products", []CompareTool{
			{Name: "Tenable Nessus", Best: "Professional network vulnerability assessment",
				Focus: "Flaws, missing patches and misconfigurations across systems, devices and apps", Targets: "Hosts on the network. Web apps in paid editions",
				Method: "Scans network services, and can sign in to check patches", CIS: "Yes, in paid editions",
				Out: "PDF, HTML, CSV in Professional. None in the free edition", Cost: "Paid. Free Essentials edition: 5 IP addresses, 30-day licence, non-commercial use",
				Links: []CompareLink{{"Product Page", "https://www.tenable.com/products/nessus"}, {"Free Edition", "https://www.tenable.com/products/nessus/nessus-essentials"}, {"Audit Files", "https://www.tenable.com/audits"}, {"Compliance", "https://docs.tenable.com/nessus/Content/Compliance.htm"}, {"Report Formats", "https://docs.tenable.com/nessus/Content/ScanReportFormats.htm"}}},
			{Name: "Qualys VMDR", Best: "Managing vulnerabilities across an organisation",
				Focus: "Finding, ranking and fixing vulnerabilities across many assets", Targets: "On-premises, cloud and internet-facing assets",
				Method: "Network scanners and installed agents", CIS: "Yes",
				Out: notStated, Cost: "Paid, 30-day trial. A separate Community Edition is free",
				Links: []CompareLink{{"Product Page", "https://www.qualys.com/apps/vulnerability-management-detection-response/"}, {"Subscriptions", "https://www.qualys.com/subscriptions/"}, {"Free Edition", "https://www.qualys.com/community-edition/"}}},
			{Name: "Rapid7 InsightVM", Note: "now part of Exposure Command", Best: "Tracking vulnerabilities across many assets",
				Focus: "Vulnerability management with on-premises scan engines", Targets: "Hosts on the network, machines with its agent, cloud instances",
				Method: "Scans probe devices for known vulnerabilities", CIS: "Yes",
				Out: "PDF, HTML, RTF, text, XML, CSV", Cost: "Paid, by asset type and use",
				Links: []CompareLink{{"Product Page", "https://www.rapid7.com/products/insightvm/"}, {"Documentation", "https://docs.rapid7.com/insightvm/"}, {"Report Formats", "https://docs.rapid7.com/insightvm/working-with-report-formats/"}, {"Pricing", "https://www.rapid7.com/products/command/pricing/"}}},
			{Name: "Burp Suite", Note: "by PortSwigger", Best: "Hands-on web application testing",
				Focus: "Manual and automated web application security testing", Targets: "Web applications",
				Method: "The scanner sends a series of test requests", CIS: notStated,
				Out: "HTML, XML (Professional)", Cost: "Paid. Free Community Edition without the scanner",
				Links: []CompareLink{{"Product Page", "https://portswigger.net/burp"}, {"Free Edition", "https://portswigger.net/burp/communitydownload"}, {"Scanner", "https://portswigger.net/burp/documentation/scanner"}, {"Reports", "https://portswigger.net/burp/documentation/desktop/automated-scanning/reporting"}}},
			{Name: "Invicti Web + API", Note: "formerly Acunetix", Best: "Automated web application and API scanning",
				Focus: "Dynamic testing of running web applications and APIs", Targets: "Web applications and APIs",
				Method: "Sends crafted requests and analyses the responses", CIS: notStated,
				Out: notStated, Cost: "Paid. Demo offered",
				Links: []CompareLink{{"Product Page", "https://www.acunetix.com/"}, {"How It Scans", "https://www.acunetix.com/vulnerability-scanner/"}}},
		}},
	}
}
