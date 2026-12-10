package web

import (
	"context"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Header checks added in the 2026-12 review: cross-origin isolation headers
// (informational), HSTS preload consistency, and headers browsers have
// removed that are still being sent.

var refHSTSPreload = check.Ref{Title: "HSTS Preload List, submission requirements", URL: "https://hstspreload.org/"}

// hstsDirectives returns the lower-case directive names of an HSTS value.
func hstsDirectives(h string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(h, ";") {
		name := strings.ToLower(strings.TrimSpace(strings.SplitN(part, "=", 2)[0]))
		if name != "" {
			out[name] = true
		}
	}
	return out
}

// hstsPreloadProblems lists why an HSTS header that asks for preloading
// does not meet the preload list's own requirements.
func hstsPreloadProblems(values []string) []string {
	var bad []string
	if len(values) > 1 {
		bad = append(bad, "Strict-Transport-Security is sent "+itoa(len(values))+" times; browsers use only the first (RFC 6797 section 8.1)")
	}
	if len(values) == 0 {
		return bad
	}
	d := hstsDirectives(values[0])
	if !d["preload"] {
		return bad
	}
	if n, ok := hstsMaxAge(values[0]); !ok || n < 31536000 {
		bad = append(bad, "preload is set but max-age is below 31536000 seconds (one year), which the preload list requires")
	}
	if !d["includesubdomains"] {
		bad = append(bad, "preload is set without includeSubDomains, which the preload list requires")
	}
	return bad
}

// deprecatedHeaders lists response headers browsers no longer act on, or
// act on in a harmful way.
func deprecatedHeaders(h interface{ Get(string) string }) []string {
	var out []string
	if v := strings.TrimSpace(h.Get("X-XSS-Protection")); v != "" && !strings.HasPrefix(v, "0") {
		out = append(out, "X-XSS-Protection: "+v+" (the browser XSS filter is removed from current browsers and could itself be abused; send 0 or drop the header and rely on Content-Security-Policy)")
	}
	if v := h.Get("Expect-CT"); v != "" {
		out = append(out, "Expect-CT: "+v+" (deprecated; Certificate Transparency is enforced by browsers without it)")
	}
	if v := h.Get("Feature-Policy"); v != "" {
		out = append(out, "Feature-Policy is sent (renamed Permissions-Policy, with a different syntax)")
	}
	for _, name := range []string{"Public-Key-Pins", "Public-Key-Pins-Report-Only"} {
		if v := h.Get(name); v != "" {
			out = append(out, name+" is sent (HTTP public key pinning is removed from browsers, and a stale pin could lock visitors out of older ones)")
		}
	}
	return out
}

func init() {
	check.Register(&check.Check{
		ID:        "WEB-HDR-008",
		Title:     "Cross-Origin Isolation Headers Not Set",
		Domain:    check.DomainWeb,
		Severity:  check.Info,
		Category:  check.CatWebApp,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		Summary:   "Checks whether each site sends Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy.",
		Rationale: "Cross-Origin-Opener-Policy stops another site that opens yours in a window from keeping a handle to it, which closes several cross-site leak and tab-hijacking techniques. Cross-Origin-Resource-Policy stops other sites from embedding your resources and so from reading them through processor side channels such as Spectre. Both are defence in depth and can break legitimate pop-up logins or shared assets, so the result is informational.",
		Detection: "Reads Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy from each site's home page. Reports when either is missing, or when Cross-Origin-Opener-Policy is unsafe-none, which is the same as not sending it. This is informational and does not affect the risk summary.",
		Fix:       "Send  Cross-Origin-Opener-Policy: same-origin  (or same-origin-allow-popups if the site opens pop-ups it must talk to, such as a payment or sign-in window) and  Cross-Origin-Resource-Policy: same-origin  (or same-site, or cross-origin for assets meant to be embedded elsewhere). Test sign-in and payment flows after the change.",
		Verify:    "curl -sI https://<site>/ | grep -i cross-origin",
		Refs:      []check.Ref{refMDN("Cross-Origin-Opener-Policy"), refMDN("Cross-Origin-Resource-Policy"), refHTTPHeadersCS},
		Standards: check.Standards{CWE: []string{"CWE-1021", "CWE-346"}, OWASP: []string{"A02:2025"}, ASVS: []string{"3.4.8", "3.5.8"}, WSTG: []string{"WSTG-CONF-07"}, NIST: []string{"SC-18", "CM-6"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return ForEachSite(ctx, s, func(st Site) check.Result {
				if r, skip := st.Redirected(); skip {
					return r
				}
				var miss []string
				coop := strings.ToLower(strings.TrimSpace(st.Home.Header.Get("Cross-Origin-Opener-Policy")))
				switch {
				case coop == "":
					miss = append(miss, "Cross-Origin-Opener-Policy is not set")
				case strings.HasPrefix(coop, "unsafe-none"):
					miss = append(miss, "Cross-Origin-Opener-Policy is unsafe-none, the same as not set")
				}
				if st.Home.Header.Get("Cross-Origin-Resource-Policy") == "" {
					miss = append(miss, "Cross-Origin-Resource-Policy is not set")
				}
				if len(miss) > 0 {
					return check.FailR(st.Name, "Cross-origin isolation headers are not set", miss...)
				}
				return check.PassR(st.Name, "Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy are set")
			})
		},
	})

	check.Register(&check.Check{
		ID:        "WEB-HDR-009",
		Title:     "HSTS Preload Requested Without Meeting Preload Requirements",
		Domain:    check.DomainWeb,
		Severity:  check.Low,
		Category:  check.CatWebApp,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
		Summary:   "Checks that a Strict-Transport-Security header carrying preload also has includeSubDomains and a max-age of at least one year, and that the header is sent once.",
		Rationale: "The preload directive asks browser vendors to ship the domain as HTTPS-only. The preload list accepts a domain only with includeSubDomains and a max-age of at least 31536000 seconds, so a header with preload and a short max-age, or without includeSubDomains, does not do what its author intended: the domain is not preloaded and first visits stay exposed to downgrade. When the header is sent twice, browsers use only the first, which is often the weaker one set by another layer.",
		Detection: "Reads every Strict-Transport-Security header on each HTTPS site's home page, including a redirect response. Fails when the header appears more than once, or when the first one has preload together with a max-age below 31536000 or without includeSubDomains. A header without preload passes here; its max-age is judged by WEB-HDR-001.",
		Fix:       "Send one header. To preload:  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload  after confirming every subdomain works over HTTPS, then submit the domain at hstspreload.org. If preloading is not wanted, remove the preload directive.",
		Verify:    "curl -sI https://<site>/ | grep -ci strict-transport-security  prints 1, and the header meets the requirements listed at hstspreload.org.",
		Refs:      []check.Ref{refHSTSPreload, {Title: "RFC 6797, HTTP Strict Transport Security", URL: "https://www.rfc-editor.org/rfc/rfc6797.html"}, refMDN("Strict-Transport-Security")},
		Standards: check.Standards{CWE: []string{"CWE-319", "CWE-523"}, OWASP: []string{"A02:2025"}, ASVS: []string{"3.4.1"}, WSTG: []string{"WSTG-CONF-07"}, NIST: []string{"SC-8", "CM-6"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return ForEachSite(ctx, s, func(st Site) check.Result {
				if !st.HTTPS {
					return check.SkipR(st.Name, "Site not served over HTTPS (see WEB-TLS-001)")
				}
				vals := st.Home.Header.Values("Strict-Transport-Security")
				if bad := hstsPreloadProblems(vals); len(bad) > 0 {
					return check.FailR(st.Name, "HSTS header is inconsistent", append(bad, vals...)...)
				}
				if len(vals) == 0 {
					return check.PassR(st.Name, "No HSTS header is sent, so there is no preload request to judge (see WEB-HDR-001)")
				}
				return check.PassR(st.Name, "HSTS header is sent once and is consistent", vals...)
			})
		},
	})

	check.Register(&check.Check{
		ID:        "WEB-HDR-010",
		Title:     "Deprecated Security Headers Still Sent",
		Domain:    check.DomainWeb,
		Severity:  check.Low,
		Category:  check.CatWebApp,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
		Summary:   "Checks for response headers that browsers have removed or replaced: X-XSS-Protection with a value other than 0, Expect-CT, Feature-Policy and Public-Key-Pins.",
		Rationale: "These headers no longer protect anyone, and some do harm. The XSS filter that X-XSS-Protection switched on has been removed from current browsers after it was shown to create vulnerabilities of its own in older ones. Feature-Policy is ignored by browsers that read Permissions-Policy, so the restrictions it lists may not apply. Public-Key-Pins is removed and a stale pin can lock users of old browsers out of the site. Sending them also suggests the header set has not been reviewed for years.",
		Detection: "Reads each site's home page headers. Fails when X-XSS-Protection is present with a value that does not start with 0, or when Expect-CT, Feature-Policy, Public-Key-Pins or Public-Key-Pins-Report-Only is present.",
		Fix:       "Remove Expect-CT, Feature-Policy and Public-Key-Pins. Send  X-XSS-Protection: 0  or remove it, and rely on Content-Security-Policy. Move any Feature-Policy rules to Permissions-Policy, which uses a different syntax.",
		Verify:    "curl -sI https://<site>/ | grep -iE 'x-xss-protection|expect-ct|feature-policy|public-key-pins'  prints nothing, or only X-XSS-Protection: 0.",
		Refs:      []check.Ref{refHTTPHeadersCS, refMDN("X-XSS-Protection"), refMDN("Expect-CT"), refSecureHeaders},
		Standards: check.Standards{CWE: []string{"CWE-477"}, OWASP: []string{"A02:2025"}, WSTG: []string{"WSTG-CONF-07"}, NIST: []string{"CM-6", "SI-2"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return ForEachSite(ctx, s, func(st Site) check.Result {
				if r, skip := st.Redirected(); skip {
					return r
				}
				if bad := deprecatedHeaders(st.Home.Header); len(bad) > 0 {
					return check.FailR(st.Name, "Deprecated security headers are sent", bad...)
				}
				return check.PassR(st.Name, "No deprecated security header is sent")
			})
		},
	})
}
