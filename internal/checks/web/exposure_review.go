package web

import (
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Exposure probes added in the 2026-12 review. Each requests fixed paths
// with GET through 127.0.0.1 and recognises a hit by the file's own format
// (anchored lines or leading bytes), never by a loose word, and every hit is
// compared with the site's answer for a path that cannot exist.

// contentType reports whether the response declares one of the media types.
func contentType(r sys.HTTPResponse, types ...string) bool {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	for _, t := range types {
		if strings.HasPrefix(ct, t) {
			return true
		}
	}
	return false
}

// heapDump marks a Spring Boot heap dump by status and media type alone.
// The path is requested with HEAD (headOnlyPaths), so there is no body.
func heapDump(r sys.HTTPResponse) bool {
	return r.Status == 200 && contentType(r, "application/octet-stream")
}

// actuatorEnv marks the Spring Boot environment endpoint: a JSON document
// with the propertySources key.
func actuatorEnv(r sys.HTTPResponse) bool {
	return r.Status == 200 && contentType(r, "application/json", "application/vnd.spring-boot.actuator") && strings.Contains(r.Body, `"propertySources"`)
}

func init() {
	for _, r := range []exposureRule{
		{
			id:        "WEB-EXP-013",
			title:     "Prometheus Metrics Endpoint Exposed",
			sev:       check.Medium,
			cat:       check.CatExposure,
			effort:    check.EffortLow,
			cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
			summary:   "Checks whether /metrics answers on a website with application metrics in the Prometheus text format.",
			rationale: "Metrics pages list internal route names, request counts per customer or tenant label, database and queue names, software versions and sometimes user identifiers or tokens placed in labels. They are meant for a monitoring server on a private network, not for visitors.",
			detection: "Requests /metrics on each site. A 200 response that is not an HTML page and has a line starting with '# HELP' or '# TYPE' followed by a metric name, as the Prometheus exposition format defines, confirms exposure. A site that returns the same page for a path that cannot exist is not reported. Because the scan itself comes from 127.0.0.1, a hit is then checked against the web server configuration: the check passes, with the restriction noted (confirm from another machine), only when the configuration it could read limits every path that answered to local clients on every server block for that port (" + localOnlyRule + "). " + localOnlyLimits,
			fix:       "Best: do not serve metrics on the public site at all. Serve them from a separate listener bound to 127.0.0.1 (or a Unix socket, or the monitoring network) and require authentication for the scraper. Otherwise limit the path to local clients in every server block or virtual host on the port (nginx: location /metrics { allow 127.0.0.1; deny all; proxy_pass ...; }; Apache: <Location /metrics> Require local </Location> in the main configuration).",
			verify:    "From another machine: curl -s -o /dev/null -w '%{http_code}' https://<site>/metrics  should print 401, 403 or 404.",
			refs:      []check.Ref{{Title: "Prometheus documentation, Exposition formats", URL: "https://prometheus.io/docs/instrumenting/exposition_formats/"}, {Title: "Prometheus documentation, Security model", URL: "https://prometheus.io/docs/operating/security/"}},
			std:       check.Standards{CWE: []string{"CWE-497"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.5"}, WSTG: []string{"WSTG-CONF-05"}, NIST: []string{"CM-7", "SI-11"}},
			probes:    []probe{{"/metrics", fileHas(`^# (HELP|TYPE) [a-zA-Z_:][a-zA-Z0-9_:]* `)}},
			localOnly: true,
		},
		{
			id:        "WEB-EXP-014",
			title:     "Go Profiling Endpoint Exposed",
			sev:       check.Medium,
			cat:       check.CatExposure,
			effort:    check.EffortLow,
			cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L",
			summary:   "Checks whether the Go net/http/pprof index at /debug/pprof/ is reachable on a website.",
			rationale: "The pprof handlers hand out heap contents, goroutine stacks with function arguments and the full command line of the process, and a profile request keeps a processor busy for as long as the caller asks. Importing net/http/pprof registers them on the default handler, so they are often published by accident.",
			detection: "Requests /debug/pprof/ on each site and looks for the index page the Go standard library serves: the '/debug/pprof/' title together with the 'Types of profiles available' heading. No profile is requested. A site that returns the same page for a path that cannot exist is not reported. Because the scan itself comes from 127.0.0.1, a hit is then checked against the web server configuration: the check passes, with the restriction noted (confirm from another machine), only when the configuration it could read limits every path that answered to local clients on every server block for that port (" + localOnlyRule + "). " + localOnlyLimits,
			fix:       "Best: do not register pprof on the public handler. Serve it from a separate listener on 127.0.0.1 (reach it through an SSH tunnel). Otherwise limit /debug/ to local clients in every server block or virtual host on the port (nginx: location /debug/ { allow 127.0.0.1; deny all; proxy_pass ...; }; Apache: <Location /debug/> Require local </Location> in the main configuration).",
			verify:    "From another machine: curl -s -o /dev/null -w '%{http_code}' https://<site>/debug/pprof/  should print 403 or 404.",
			refs:      []check.Ref{{Title: "Go standard library, net/http/pprof", URL: "https://pkg.go.dev/net/http/pprof"}, refWSTGConf02},
			std:       check.Standards{CWE: []string{"CWE-489", "CWE-497"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.2", "13.4.5"}, WSTG: []string{"WSTG-CONF-02"}, NIST: []string{"CM-7", "SI-11"}},
			probes: []probe{{"/debug/pprof/", func(r sys.HTTPResponse) bool {
				return r.Status == 200 && strings.Contains(r.Body, "<title>/debug/pprof/</title>") && strings.Contains(r.Body, "Types of profiles available")
			}}},
			localOnly: true,
		},
		{
			id:        "WEB-EXP-015",
			title:     "Spring Boot Heap Dump or Environment Endpoint Exposed",
			sev:       check.High,
			cat:       check.CatExposure,
			effort:    check.EffortLow,
			cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			summary:   "Checks whether /actuator/heapdump or /actuator/env answers on a website without authentication.",
			rationale: "A heap dump is a copy of the application's memory: database passwords, session tokens, API keys and customer records in clear text. The env endpoint prints configuration properties and environment variables. Both are read by automated scanners within hours of being published.",
			detection: "Sends a HEAD request for /actuator/heapdump and a GET request for /actuator/env on each site. The heap dump is recognised by HTTP 200 with the media type application/octet-stream in the response headers only; a HEAD response has no body, so no part of the dump is transferred to the scan. An application that answers HEAD differently from GET on that path is not detected by this probe. The env endpoint is recognised by HTTP 200, a JSON media type and the propertySources key. A site that returns the same content for a path that cannot exist is not reported. Because the scan itself comes from 127.0.0.1, a hit is then checked against the web server configuration: the check passes, with the restriction noted (confirm from another machine), only when the configuration it could read limits every path that answered to local clients on every server block for that port (" + localOnlyRule + "). " + localOnlyLimits + " WEB-APP-006 covers the application properties that publish these endpoints.",
			fix:       "Best: do not serve the actuator on the public site at all. Set management.endpoints.web.exposure.include=health,info, move management.server.port to a port that is not published (with management.server.address=127.0.0.1), and require authentication for every actuator endpoint. Otherwise limit the path to local clients in every server block or virtual host on the port (nginx: location /actuator { allow 127.0.0.1; deny all; proxy_pass ...; }; Apache: <Location /actuator> Require local </Location> in the main configuration). Treat every secret the application held as leaked and rotate it.",
			verify:    "curl -s -o /dev/null -w '%{http_code}' https://<site>/actuator/heapdump  should print 401, 403 or 404.",
			refs:      []check.Ref{refSpringAct, refWSTGConf02},
			std:       check.Standards{CWE: []string{"CWE-306", "CWE-497"}, OWASP: []string{"A02:2025", "A01:2025"}, ASVS: []string{"13.4.5"}, WSTG: []string{"WSTG-CONF-05"}, NIST: []string{"CM-7", "AC-3"}},
			probes:    []probe{{"/actuator/heapdump", heapDump}, {"/actuator/env", actuatorEnv}},
			localOnly: true,
		},
		{
			id:        "WEB-EXP-016",
			title:     "macOS .DS_Store File Exposed",
			sev:       check.Medium,
			cat:       check.CatExposure,
			effort:    check.EffortLow,
			cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
			summary:   "Checks whether a .DS_Store file left by macOS Finder can be downloaded from the web root.",
			rationale: "A .DS_Store file records the names of the files and folders beside it. Published with a site uploaded from a Mac, it works as a directory listing: it reveals backups, configuration files and unlinked folders even when listings are turned off.",
			detection: "Requests /.DS_Store on each site. A 200 response that is not an HTML page and starts with the file format's leading bytes (00 00 00 01 followed by 'Bud1') confirms exposure. A site that returns the same content for a path that cannot exist is not reported.",
			fix:       "Delete .DS_Store files from the web root (find <docroot> -name .DS_Store -delete), exclude them in the deploy tool, and deny dot files at the web server.",
			verify:    "curl -s -o /dev/null -w '%{http_code}' https://<site>/.DS_Store  should print 403 or 404.",
			refs:      []check.Ref{refWSTGConf04},
			std:       check.Standards{CWE: []string{"CWE-538", "CWE-548"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.7"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"CM-7"}},
			probes:    []probe{{"/.DS_Store", magicHit("\x00\x00\x00\x01Bud1")}},
		},
		{
			id:        "WEB-EXP-017",
			title:     "Password File .htpasswd Downloadable",
			sev:       check.High,
			cat:       check.CatExposure,
			effort:    check.EffortLow,
			cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			summary:   "Checks whether a .htpasswd file with user names and password hashes can be downloaded from the web root.",
			rationale: "The file holds the accounts that protect an area of the site. Its hashes can be attacked offline at any speed, and the older formats still found in such files (crypt, unsalted SHA-1, MD5-based apr1) fall quickly. Apache refuses .ht* files by default, but nginx and other servers serve them like any file.",
			detection: "Requests /.htpasswd on each site. A 200 response that is not an HTML page and has a line in the file's format (a user name, a colon and a recognised hash: apr1, bcrypt, SHA-1, SHA-256 or SHA-512 crypt, or 13-character crypt) confirms exposure. Hashes never reach the report. A site that returns the same page for a path that cannot exist is not reported.",
			fix:       "Keep password files outside the web root (for example /etc/nginx/.htpasswd with mode 640), deny dot files at the web server, and change every password in the exposed file.",
			verify:    "curl -s -o /dev/null -w '%{http_code}' https://<site>/.htpasswd  should print 403 or 404.",
			refs:      []check.Ref{{Title: "Apache HTTP Server, htpasswd: security considerations", URL: "https://httpd.apache.org/docs/2.4/programs/htpasswd.html"}, refWSTGConf04},
			std:       check.Standards{CWE: []string{"CWE-538", "CWE-916"}, OWASP: []string{"A02:2025", "A04:2025"}, ASVS: []string{"13.4.7"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"CM-7", "IA-5"}},
			probes:    []probe{{"/.htpasswd", fileHas(`^[^:\s]{1,255}:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$)\S+\r?$`, `^[^:\s]{1,255}:[A-Za-z0-9./]{13}\r?$`)}},
		},
	} {
		check.Register(exposureCheck(r))
	}
}
