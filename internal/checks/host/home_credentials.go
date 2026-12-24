package host

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// homeSecretFiles are the credential and history files, relative to a home
// folder, whose owner and permissions are judged. They are never opened.
var homeSecretFiles = []string{
	// Credentials of command line tools.
	".aws/credentials", ".azure/msal_token_cache.json", ".config/gcloud/credentials.db", ".kube/config",
	".docker/config.json", ".git-credentials", ".pgpass", ".my.cnf", ".npmrc", ".pypirc",
	// History of shells: bash, zsh (two usual names), BusyBox ash, ksh, csh and fish.
	".bash_history", ".zsh_history", ".histfile", ".ash_history", ".sh_history", ".history", ".local/share/fish/fish_history",
	// History of database clients: MySQL, MariaDB, PostgreSQL, Redis, SQLite and MongoDB (new and old shell).
	".mysql_history", ".mariadb_history", ".psql_history", ".rediscli_history", ".sqlite_history",
	".mongodb/mongosh/mongosh_repl_history", ".dbshell",
}

// home is a home folder with the accounts that share it.
type home struct {
	dir  string
	uids []int
	name string // the first account that names it
}

// homes lists the home folders in /etc/passwd in file order.
func homes(passwd string) []*home {
	byDir := map[string]*home{}
	var out []*home
	for _, l := range activeLines(passwd) {
		f := strings.Split(l, ":")
		if len(f) < 7 || !strings.HasPrefix(f[5], "/") {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		dir := filepath.Clean(f[5])
		if byDir[dir] == nil {
			byDir[dir] = &home{dir: dir, name: f[0]}
			out = append(out, byDir[dir])
		}
		byDir[dir].uids = append(byDir[dir].uids, uid)
	}
	return out
}

// closedGroups returns a function that reports whether a group has no member
// other than the given accounts and root, as with the group of the same name that
// most distributions create for each account. A group it does not know is open.
func closedGroups(passwd, group string) func(gid int, uids []int) bool {
	uidOf, members := map[string]int{}, map[int][]int{}
	known := map[int]bool{}
	for _, l := range activeLines(group) {
		if f := strings.Split(l, ":"); len(f) >= 4 {
			if gid, err := strconv.Atoi(f[2]); err == nil {
				known[gid] = true
			}
		}
	}
	for _, l := range activeLines(passwd) {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err != nil || err2 != nil {
			continue
		}
		uidOf[f[0]] = uid
		members[gid] = append(members[gid], uid)
	}
	for _, l := range activeLines(group) {
		f := strings.Split(l, ":")
		if len(f) < 4 {
			continue
		}
		gid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		for _, name := range strings.Split(f[3], ",") {
			if name = strings.TrimSpace(name); name == "" {
				continue
			}
			uid, ok := uidOf[name]
			if !ok {
				uid = -1 // from a directory service
			}
			members[gid] = append(members[gid], uid)
		}
	}
	return func(gid int, uids []int) bool {
		return known[gid] && !slices.ContainsFunc(members[gid], func(uid int) bool { return uid != 0 && !slices.Contains(uids, uid) })
	}
}

// maxHomes bounds the home folders one scan looks into.
var maxHomes = 20000

func init() {
	check.Register(&check.Check{
		ID: "HOST-SEC-002", Title: "Credential or History Files Open to Other Accounts", Domain: check.DomainHost,
		Severity: check.Medium, Category: check.CatAccess, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "Checks who may read the files in which command line tools keep passwords, tokens and typed commands.",
		Rationale: "Cloud, container, Git and database tools store their keys in small files in the home folder, and shells and database clients store what was typed, often with a password in it. If another account can read such a file, one hacked website or service account is enough to reach the cloud account, the cluster or the database.",
		Detection: "Looks at the owner and permissions, never the contents, of these files in the home folder of each account in /etc/passwd: " + strings.Join(homeSecretFiles, ", ") + ". Fails when the group or others may read or write one, or when it belongs to neither the account nor root. A group counts only when /etc/group and /etc/passwd show another member. POSIX access lists are not read, so an account that only such a list lets in is missed; a file or home folder where that is possible is noted. A file in a home folder that lets only its owner in cannot be reached by others, so its permissions are noted and do not fail; folders between the two, such as .aws, are not judged. A link that has an absolute path or leads out of the home folder is not followed and is noted. Accounts from a directory service are not covered.",
		Fix:       "chmod 600 <file>  and, when the owner is wrong,  chown <account>: <file>  for each listed file. If others could read a credential, treat it as copied: create a new key, token or password and revoke the old one. Remove passwords from a history file, and pass them to tools through a prompt or a protected file from now on.",
		Verify:    "stat -c '%a %U %n' <file>  shows 600 and the name of the account.",
		Refs: []check.Ref{
			{Title: "MITRE ATT&CK T1552.001, Unsecured Credentials: Credentials In Files", URL: "https://attack.mitre.org/techniques/T1552/001/"},
			{Title: "MITRE ATT&CK T1552.003, Unsecured Credentials: Shell History", URL: "https://attack.mitre.org/techniques/T1552/003/"},
			{Title: "PostgreSQL documentation, The Password File", URL: "https://www.postgresql.org/docs/current/libpq-pgpass.html"},
			refNISTIA5,
		},
		Standards: check.Standards{CWE: []string{"CWE-732", "CWE-522"}, OWASP: []string{"A01:2025"}, NIST: []string{"IA-5", "AC-3", "AC-6"}, CISTopic: "Protect credential files in home folders (CIS Controls v8.1 3.3)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			text, st := readState(ctx, s, "/etc/passwd")
			if st != fileRead {
				return []check.Result{check.IncompleteR("/etc/passwd", "The list of accounts could not be read in full, so the home folders are unknown")}
			}
			group, st := readState(ctx, s, "/etc/group")
			if st != fileRead {
				group = "" // then every group counts as open
			}
			closed := closedGroups(text, group)
			var bad, notes, unread []string
			seen := 0
			all := homes(text)
			if len(all) > maxHomes {
				all = all[:maxHomes]
				unread = append(unread, fmt.Sprintf("only the first %d home folders were looked at", maxHomes))
			}
			for _, h := range all {
				if ctx.Err() != nil {
					unread = append(unread, "the time limit was reached")
					break
				}
				dir, err := statResolved(s, h.dir)
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil {
					unread = append(unread, h.dir)
					continue
				}
				if !dir.IsDir {
					continue // such as /dev/null, which some systems give to service accounts
				}
				reach := dir.Mode.Perm() & 0o011
				if closed(dir.GID, h.uids) {
					reach &^= 0o010
				}
				partly := false
				for _, rel := range homeSecretFiles {
					f, err := s.StatIn(h.dir, rel)
					p := filepath.Join(h.dir, rel)
					switch {
					case errors.Is(err, fs.ErrNotExist):
						continue
					case errors.Is(err, sys.ErrOutside):
						notes = append(notes, p+" is a link with an absolute path or out of the home folder, and was not followed")
						continue
					case err != nil:
						partly = true
						continue
					case !f.Mode.IsRegular():
						continue
					}
					seen++
					if f.UID != 0 && !slices.Contains(h.uids, f.UID) {
						bad = append(bad, fmt.Sprintf("%s belongs to uid %d, not to %s or root", p, f.UID, h.name))
						continue
					}
					open := f.Mode.Perm() & 0o066
					if closed(f.GID, h.uids) {
						open &^= 0o060
					}
					if open == 0 {
						if f.Mode.Perm()&0o060 != 0 {
							notes = append(notes, fmt.Sprintf("%s %s: its group has no other member (an access list, see getfacl, can still let one in and is not read)", perm(f.Mode), p))
						}
						continue
					}
					if reach == 0 {
						why := ""
						if dir.Mode.Perm()&0o010 != 0 {
							why = ", whose group has no other member; an access list, see getfacl, can still let one in and is not read"
						}
						notes = append(notes, fmt.Sprintf("%s %s: only the home folder (%s) keeps other accounts out%s", perm(f.Mode), p, perm(dir.Mode), why))
						continue
					}
					bad = append(bad, fmt.Sprintf("%s %s is open to the group or to others", perm(f.Mode), p))
				}
				if partly {
					unread = append(unread, h.dir)
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("home folders", fmt.Sprintf("%d credential or history file(s) are open to other accounts", len(bad)), capLines(bad, 30)...)}
			case len(unread) > 0:
				return []check.Result{check.IncompleteR("home folders", "Some home folders could not be looked at. Run the scan as root", capLines(unread, 10)...)}
			}
			return []check.Result{check.PassR("home folders", fmt.Sprintf("%d credential or history file(s) are closed to other accounts", seen), capLines(notes, 10)...)}
		},
	})
}
