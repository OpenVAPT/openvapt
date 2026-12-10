package network

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Regression tests for the read-back review of 2026-12-09.

// readLog counts the files opened under a prefix.
type readLog struct {
	*sys.Fake
	mu     sync.Mutex
	prefix string
	n      int
}

func (r *readLog) ReadFile(ctx context.Context, p string) (sys.ReadResult, error) {
	if strings.HasPrefix(p, r.prefix) {
		r.mu.Lock()
		r.n++
		r.mu.Unlock()
	}
	return r.Fake.ReadFile(ctx, p)
}

// The cap of 50 included rsync files is tested before a file is opened, so
// file 51 and later are never read.
func TestRsyncIncludeCapBeforeRead(t *testing.T) {
	files := map[string]string{"/etc/rsyncd.conf": "&include /etc/rsyncd.d\n"}
	for i := 0; i < 80; i++ {
		files[fmt.Sprintf("/etc/rsyncd.d/m%02d.conf", i)] = fmt.Sprintf("[m%02d]\npath = /srv/m\nhosts allow = 10.0.0.5\n", i)
	}
	dir := map[string]sys.FileInfo{"/etc/rsyncd.d": {Path: "/etc/rsyncd.d", Mode: fs.ModeDir | 0o755, IsDir: true}}
	r := &readLog{Fake: &sys.Fake{Files: files, Infos: dir}, prefix: "/etc/rsyncd.d/"}
	_, complete := rsyncExpand(context.Background(), r, confText{Path: "/etc/rsyncd.conf", Text: files["/etc/rsyncd.conf"]})
	if complete {
		t.Error("80 included files with a cap of 50 must leave the result incomplete")
	}
	if r.n != 50 {
		t.Errorf("%d included files were opened, want 50", r.n)
	}
}

// pg_hba.conf under /var/lib/pgsql belongs to the postgres account: a
// symbolic link there, or at a file it includes, is never followed.
func TestPgHBALinkUnderVarLibNotFollowed(t *testing.T) {
	link := sys.FileInfo{Mode: fs.ModeSymlink | 0o777}
	for _, tc := range []struct {
		name  string
		files map[string]string
		links []string
	}{
		{"the file itself", map[string]string{"/var/lib/pgsql/data/pg_hba.conf": "host all all 0.0.0.0/0 trust\n"}, []string{"/var/lib/pgsql/data/pg_hba.conf"}},
		{"an included file", map[string]string{
			"/var/lib/pgsql/data/pg_hba.conf": "include extra.conf\n",
			"/var/lib/pgsql/data/extra.conf":  "host all all 0.0.0.0/0 trust\n",
		}, []string{"/var/lib/pgsql/data/extra.conf"}},
	} {
		f := &sys.Fake{Files: tc.files, Infos: map[string]sys.FileInfo{}}
		for _, p := range tc.links {
			i := link
			i.Path = p
			f.Infos[p] = i
		}
		rules, complete := pgHBARules(context.Background(), f)
		if len(rules) != 0 {
			t.Errorf("%s: a link under /var/lib/pgsql was read: %+v", tc.name, rules)
		}
		if tc.name == "an included file" && complete {
			t.Errorf("%s: an include that was not read must leave the result incomplete", tc.name)
		}
	}
	// The same file as a regular file is read.
	f := &sys.Fake{Files: map[string]string{"/var/lib/pgsql/data/pg_hba.conf": "host all all 0.0.0.0/0 trust\n"}}
	if rules, _ := pgHBARules(context.Background(), f); len(rules) != 1 {
		t.Errorf("a regular pg_hba.conf must be read, got %+v", rules)
	}
}

// A PostgreSQL file under /var/lib/pgsql that is a symbolic link (a data
// folder moved to another disk) is not read. The check must say so with
// Incomplete, never Skip as if PostgreSQL had no configuration, and never
// Pass.
func TestLinkedPostgresConfigIsIncomplete(t *testing.T) {
	for _, tc := range []struct{ id, path string }{
		{"NET-DB-004", "/var/lib/pgsql/data/pg_hba.conf"},
		{"NET-DB-019", "/var/lib/pgsql/data/pg_hba.conf"},
		{"NET-DB-024", "/var/lib/pgsql/data/pg_hba.conf"},
		{"NET-DB-020", "/var/lib/pgsql/data/postgresql.conf"},
		{"NET-DB-021", "/var/lib/pgsql/16/data/postgresql.conf"},
		{"NET-DB-022", "/var/lib/pgsql/data/postgresql.conf"},
	} {
		c := check.Get(tc.id)
		if c == nil {
			t.Fatalf("%s is not registered", tc.id)
		}
		f := &sys.Fake{Files: map[string]string{tc.path: "ssl = on\nlog_connections = on\npassword_encryption = scram-sha-256\nlocal all all peer\n"},
			Infos: map[string]sys.FileInfo{tc.path: {Path: tc.path, Mode: fs.ModeSymlink | 0o777}}}
		rs := c.Run(context.Background(), f)
		if len(rs) != 1 || rs[0].Status != check.Incomplete || !strings.Contains(rs[0].Message, "symbolic link") {
			t.Errorf("%s with %s as a link: want Incomplete naming the link, got %+v", tc.id, tc.path, rs)
		}
		// A second cluster that reads cleanly does not hide the gap.
		other := "/etc/postgresql/16/main/" + tc.path[strings.LastIndex(tc.path, "/")+1:]
		f.Files[other] = f.Files[tc.path]
		rs = c.Run(context.Background(), f)
		if len(rs) != 1 || rs[0].Status == check.Pass || rs[0].Status == check.Skip {
			t.Errorf("%s with one cluster read and one behind a link: want no Pass and no Skip, got %+v", tc.id, rs)
		}
		// Absent stays Skip.
		if rs := c.Run(context.Background(), &sys.Fake{}); len(rs) != 1 || rs[0].Status != check.Skip {
			t.Errorf("%s without PostgreSQL: want Skip, got %+v", tc.id, rs)
		}
	}
}
