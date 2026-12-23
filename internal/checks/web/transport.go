package web

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

func init() {
	check.Register(&check.Check{
		ID:        "WEB-TLS-001",
		Title:     "Site Available Over Plain HTTP Without Redirect",
		Domain:    check.DomainWeb,
		Severity:  check.Medium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
		Summary:   "Checks that every site redirects http:// requests to https://.",
		Rationale: "Pages served over plain HTTP can be read and changed by anyone on the network path, including injected malware and stolen session cookies.",
		Detection: "Requests http://<site>/ through 127.0.0.1 port 80 without following redirects. Every other port where the site's own configuration serves plain HTTP (for example 8080) is judged too, by the home page already fetched there. A 301/302/307/308 to an https:// URL passes, as does a refused connection (nothing listens on port 80). Any other response fails. A timeout or other error is Incomplete, because a slow or half-open port 80 proves nothing.",
		Fix:       "Apache: in the port 80 vhost add  Redirect permanent / https://<site>/ . nginx: return 301 https://$host$request_uri; . Get a free certificate with certbot if HTTPS is not set up yet.",
		Verify:    "curl -sI http://<site>/  should show a 301 with Location: https://...",
		Refs:      []check.Ref{{Title: "OWASP Transport Layer Security Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"}},
		Standards: check.Standards{CWE: []string{"CWE-319"}, OWASP: []string{"A04:2025"}, ASVS: []string{"12.2.1"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-8"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			port80 := map[string]fetched{} // a name can have several HTTPS ports
			return ForEachSite(ctx, s, func(st Site) check.Result {
				if !st.HTTPS {
					return judgePlain(s, fetched{site: st}) // each plain HTTP port is a site of its own
				}
				// Every plain HTTP port of the name counts, and port 80 always.
				plain, has80 := st.plain, false
				for _, f := range plain {
					has80 = has80 || f.site.Port == sys.DefaultPort("http")
				}
				if !has80 {
					f, done := port80[st.Name]
					if !done {
						f.site = Site{Name: st.Name, Port: sys.DefaultPort("http")}
						if collect.OffLoopback(s, st.Name, f.site.Port) {
							f.err = collect.ErrOffLoopback
						} else {
							f.site.Home, f.err = s.HTTPDo(ctx, f.site.request("/"))
						}
						port80[st.Name] = f
					}
					plain = append([]fetched{f}, plain...)
				}
				worst := judgePlain(s, plain[0])
				for _, f := range plain[1:] {
					if r := judgePlain(s, f); r.Status == check.Fail && worst.Status != check.Fail || r.Status == check.Incomplete && worst.Status == check.Pass {
						worst = r
					}
				}
				return worst
			})
		},
	})

	check.Register(&check.Check{
		ID:        "WEB-CK-001",
		Title:     "Cookies Missing Secure, HttpOnly or SameSite",
		Domain:    check.DomainWeb,
		Severity:  check.Medium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
		Summary:   "Checks the security attributes and name prefixes of the cookies the home page sets.",
		Rationale: "Without Secure, cookies leak over plain HTTP. Without HttpOnly, any XSS bug can steal a session. Without SameSite, cross-site request forgery is easier. A cookie named __Host- or __Secure- that breaks the prefix rules, or SameSite=None without Secure, is rejected by current browsers, so the application silently loses it.",
		Detection: "Inspects every Set-Cookie header on each site's home page. Fails when a cookie on an HTTPS site lacks Secure; when SameSite=None is set without Secure; when a __Secure- cookie lacks Secure; when a __Host- cookie lacks Secure, has a Domain attribute or a Path other than /; and when a cookie whose name looks like a session or login cookie (for example PHPSESSID, JSESSIONID, sid, session, auth, token, remember) lacks HttpOnly or SameSite. Other cookies that lack HttpOnly or SameSite are listed as notes and do not fail, because preference and consent cookies are often read by scripts on purpose. Cookies being deleted (expired or Max-Age 0) are ignored, and anti-CSRF cookies such as XSRF-TOKEN are not required to be HttpOnly because scripts must read them. Cookies set on redirect responses are evaluated too, because browsers store them. Cookie values are never recorded.",
		Fix:       "PHP: session.cookie_secure=1, session.cookie_httponly=1, session.cookie_samesite=Lax in php.ini . Frameworks have equivalent settings (e.g. Laravel config/session.php). Use HttpOnly for every cookie JavaScript does not need to read. For the strongest binding, name the session cookie with the __Host- prefix and send it with Secure and Path=/ and no Domain.",
		Verify:    "curl -sI https://<site>/ | grep -i set-cookie",
		Refs:      []check.Ref{{Title: "OWASP Session Management Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"}, {Title: "RFC 6265, HTTP State Management Mechanism", URL: "https://www.rfc-editor.org/rfc/rfc6265.html"}, {Title: "IETF HTTP Working Group, Cookies: HTTP State Management Mechanism (RFC 6265bis draft): cookie name prefixes and SameSite", URL: "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis"}, refMDN("Set-Cookie")},
		Standards: check.Standards{CWE: []string{"CWE-614", "CWE-1004", "CWE-1275"}, OWASP: []string{"A02:2025", "A07:2025"}, ASVS: []string{"3.3.1", "3.3.4", "3.3.2"}, WSTG: []string{"WSTG-SESS-02"}, NIST: []string{"SC-8", "SC-23"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return ForEachSite(ctx, s, func(st Site) check.Result {
				// Cookies set on a redirect are stored by the browser like
				// any other, so a 3xx home page is evaluated too.
				if len(st.Home.Cookies) == 0 {
					return check.PassR(st.Name, "Home page sets no cookies")
				}
				var bad, notes []string
				for _, c := range st.Home.Cookies {
					if deletionCookie(c) {
						continue // a cookie being cleared carries no value to protect
					}
					b, n := judgeCookie(c, st.HTTPS)
					if len(b) > 0 {
						bad = append(bad, c.Name+": "+strings.Join(b, "; "))
					}
					if len(n) > 0 {
						notes = append(notes, c.Name+" (not a session cookie by name, noted only): "+strings.Join(n, "; "))
					}
				}
				if len(bad) > 0 {
					return check.FailR(st.Name, "Cookies are missing security attributes or break cookie prefix rules", append(bad, notes...)...)
				}
				return check.PassR(st.Name, "Session cookies carry Secure, HttpOnly and SameSite, and no cookie breaks the prefix rules", notes...)
			})
		},
	})
}

// sessionCookieName matches cookie names that carry a session or a login.
var sessionCookieName = regexp.MustCompile(`(?i)sess|(^|[^a-z])s?sid($|[^a-z])|auth|token|jwt|login|remember|identity|sso|^\.aspnetcore\.|^laravel_|^wordpress_(logged_in|sec)|^connect\.sid$`)

// judgeCookie returns the failures and the lower-level notes for one cookie.
func judgeCookie(c *http.Cookie, https bool) (bad, notes []string) {
	if https && !c.Secure {
		bad = append(bad, "missing Secure")
	}
	if c.SameSite == http.SameSiteNoneMode && !c.Secure {
		bad = append(bad, "SameSite=None without Secure (browsers reject the cookie)")
	}
	lower := strings.ToLower(c.Name) // browsers match the prefixes case-insensitively
	switch {
	case strings.HasPrefix(lower, "__host-"):
		if !c.Secure {
			bad = append(bad, "__Host- prefix without Secure (browsers reject the cookie)")
		}
		if c.Domain != "" {
			bad = append(bad, "__Host- prefix with a Domain attribute (browsers reject the cookie)")
		}
		if c.Path != "/" {
			bad = append(bad, "__Host- prefix without Path=/ (browsers reject the cookie)")
		}
	case strings.HasPrefix(lower, "__secure-"):
		if !c.Secure {
			bad = append(bad, "__Secure- prefix without Secure (browsers reject the cookie)")
		}
	}
	session := sessionCookieName.MatchString(c.Name) && !csrfCookie(c.Name)
	var miss []string
	if !c.HttpOnly && !csrfCookie(c.Name) {
		miss = append(miss, "missing HttpOnly")
	}
	if c.SameSite == 0 {
		miss = append(miss, "missing SameSite")
	}
	if session {
		bad = append(bad, miss...)
	} else {
		notes = miss
	}
	return bad, notes
}

// notServed reports an error meaning nothing listens on the port: the kernel
// refused the connection, or a simulated system has no response for it.
func notServed(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrNotExist)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// deletionCookie reports a Set-Cookie that clears a cookie: Max-Age 0 or a
// negative value (net/http reports both as MaxAge < 0), or an expiry date in
// the past.
func deletionCookie(c *http.Cookie) bool {
	return c.MaxAge < 0 || !c.Expires.IsZero() && c.Expires.Before(time.Now())
}

// csrfCookie reports an anti-CSRF token cookie (for example XSRF-TOKEN or
// csrftoken). The double-submit pattern needs JavaScript to read it, so
// HttpOnly is not expected.
func csrfCookie(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "xsrf") || strings.Contains(n, "csrf")
}

// judgePlain judges what one plain HTTP port of a site answered.
func judgePlain(s sys.System, f fetched) check.Result {
	name, port := f.site.Name, f.site.Port
	if port == "" {
		port = sys.DefaultPort("http")
	}
	if errors.Is(f.err, collect.ErrOffLoopback) {
		return check.IncompleteR(name, "Plain HTTP on port "+port+" was not assessed: "+f.err.Error())
	}
	if f.err != nil {
		n, _ := strconv.Atoi(port)
		if ls, _ := collect.Listeners(s); notServed(f.err) && collect.ListensOn(ls, n) {
			return check.IncompleteR(name, "Plain HTTP was not assessed: port "+port+" is refused on 127.0.0.1 but open on another address of this machine")
		}
		if notServed(f.err) {
			return check.PassR(name, "Plain HTTP is not served (connection refused on port "+port+")")
		}
		return check.IncompleteR(name, "Plain HTTP could not be assessed: the request to port "+port+" failed without a refusal (timeout or other error), so it is unknown whether the site is served over HTTP", f.err.Error())
	}
	r := f.site.Home
	loc := r.Header.Get("Location")
	if r.Status >= 300 && r.Status < 400 && strings.HasPrefix(strings.ToLower(loc), "https://") {
		return check.PassR(name, "HTTP redirects to HTTPS", loc)
	}
	return check.FailR(name, "Site content is served over plain HTTP", "HTTP status "+itoa(r.Status)+" on port "+port)
}
