package host

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// secretEnvName matches variable names that hold a secret by convention.
// Names that end in _FILE point at a file instead, which is the better way.
var secretEnvName = regexp.MustCompile(`(?i)(^|_)(PASSWORD|PASSWD|PASS|SECRET|SECRET_KEY|SECRET_KEY_BASE|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY|ENCRYPTION_KEY|CREDENTIALS?|PWD)$|^PGPASSWORD$`)

// keyFilePath matches a KEY or CREDENTIALS variable that names a file, which
// is how a mounted secret is used.
var (
	keyVarName  = regexp.MustCompile(`(?i)(KEY|CREDENTIALS?)$`)
	keyFilePath = regexp.MustCompile(`^/[\w.-]+(/[\w.-]+)+$`)
)

// urlWithPassword matches scheme://user:password@host.
var urlWithPassword = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://[^/@\s:]*:[^/@\s]+@`)

// secretEnvNames returns the names, never the values, of the environment
// variables that hold a secret.
func secretEnvNames(env []string) []string {
	var out []string
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		switch strings.ToLower(value) {
		case "", "true", "false", "yes", "no", "0", "1":
			continue
		}
		if urlWithPassword.MatchString(value) {
			out = append(out, name+" (an address with a password in it)")
		} else if name != "PWD" && secretEnvName.MatchString(name) && !(keyVarName.MatchString(name) && keyFilePath.MatchString(value)) {
			out = append(out, name)
		}
	}
	return out
}

func init() {
	check.Register(&check.Check{
		ID: "HOST-CTR-016", Title: "Secrets in Container Environment Variables", Domain: check.DomainHost,
		Severity: check.Medium, Category: check.CatExposure, Effort: check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "Looks for passwords, tokens and keys passed to containers as environment variables.",
		Rationale: "An environment variable is easy to leak. Docker keeps it in clear text on disk and shows it to anyone who may run docker inspect, every process in the container inherits it, and error pages and crash reports often print the whole environment. A secret in a mounted file can be limited to one user and rotated without rebuilding the container.",
		Detection: "Reads the Env list in /var/lib/docker/containers/*/config.v2.json (needs root) and reports variables whose name ends in a word such as PASSWORD, SECRET, TOKEN, API_KEY or PRIVATE_KEY and that have a value, and variables whose value is an address with a password in it. Names that end in _FILE, and key or credential names whose value is a file path, are not reported. Only the container id and the variable name are recorded, never the value. A secret under another name is not found.",
		Fix:       "Move each value to a secret file: a Docker Compose or Swarm secret mounted under /run/secrets, or a root-only file mounted read-only, and use the image's _FILE variable (for example MYSQL_ROOT_PASSWORD_FILE) where it has one. Recreate the container and change every value that was in the environment.",
		Verify:    "docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' <container> | cut -d= -f1  lists no secret names.",
		Refs:      []check.Ref{{Title: "Docker documentation, Secrets in Compose", URL: "https://docs.docker.com/compose/how-tos/use-secrets/"}, refOWASPDock, refNIST190},
		Standards: check.Standards{CWE: []string{"CWE-526", "CWE-522"}, OWASP: []string{"A02:2025"}, NIST: []string{"IA-5(7)", "SC-28"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			cs, complete := containersMore(ctx, s)
			var bad []string
			for _, c := range cs {
				if !c.userKnown {
					complete = false
				}
				if names := secretEnvNames(c.env); len(names) > 0 {
					bad = append(bad, c.id+": "+strings.Join(names, ", "))
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("containers", "Containers receive secrets as environment variables", bad...)}
			case !complete:
				return []check.Result{check.IncompleteR("containers", "Some container configurations could not be read (run as root)")}
			case len(cs) == 0:
				return []check.Result{check.SkipR("containers", "No Docker containers found")}
			}
			return []check.Result{check.PassR("containers", fmt.Sprintf("%d container(s) checked; no variable has a name that suggests a secret", len(cs)))}
		},
	})
}
