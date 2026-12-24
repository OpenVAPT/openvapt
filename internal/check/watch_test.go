package check

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

type closedFiles struct{ *sys.Fake }

func (closedFiles) ReadFile(context.Context, string) (sys.ReadResult, error) {
	return sys.ReadResult{}, fs.ErrPermission
}

func TestUnreadPathsChangeTheResult(t *testing.T) {
	there := &sys.Fake{Infos: map[string]sys.FileInfo{"/a": {Path: "/a"}}}
	hidden := &sys.Fake{}
	skip := []Result{SkipR("x", "Nothing found")}
	for _, c := range []struct {
		name string
		s    *sys.Fake
		in   []Result
		want []Status
	}{
		{"a Pass", hidden, []Result{PassR("x", "ok")}, []Status{Incomplete}},
		{"a setting that was not found", hidden, []Result{MissingR("x", "not set")}, []Status{Incomplete}},
		{"a Fail", hidden, []Result{FailR("x", "bad")}, []Status{Fail}},
		{"a Skip, the file is there", there, skip, []Status{Incomplete}},
		{"a Skip, nothing visible", hidden, skip, []Status{Skip}},
		{"two targets", hidden, []Result{PassR("x", "ok"), PassR("y", "ok")}, []Status{Pass, Pass, Incomplete}},
		{"two targets, path named", hidden, []Result{PassR("x", "ok"), IncompleteR("y", "closed", "/a")}, []Status{Pass, Incomplete}},
		{"no result", hidden, nil, nil},
	} {
		run := careful(func(ctx context.Context, s sys.System) []Result {
			_, _ = s.ReadFile(ctx, "/a")
			return c.in
		})
		got := run(t.Context(), closedFiles{c.s})
		var st []Status
		for _, r := range got {
			st = append(st, r.Status)
		}
		if !slices.Equal(st, c.want) {
			t.Errorf("%s: %v, want %v", c.name, st, c.want)
		}
		if c.name == "a Fail" && !slices.Contains(got[0].Evidence, notOpened+"/a") {
			t.Errorf("the Fail does not name the path: %q", got[0].Evidence)
		}
		if c.name == "a Skip, nothing visible" && !strings.HasSuffix(got[0].Message, notSeen) {
			t.Errorf("the Skip does not say that not all was visible: %s", got[0].Message)
		}
	}
	if skip[0].Message != "Nothing found" {
		t.Error("the results of the check were changed in place")
	}
}

// lookups is a system with a link into a closed folder and a closed folder.
type lookups struct{ *sys.Fake }

func (lookups) Stat(p string) (sys.FileInfo, error) {
	return sys.FileInfo{Path: p, Refused: p == "/link"}, nil
}

func (lookups) Glob(string) ([]string, error) {
	return nil, &sys.ClosedError{Folders: []string{"/opt/shut"}}
}

func TestLinksAndFoldersThatAreClosed(t *testing.T) {
	s := lookups{&sys.Fake{}}
	link := careful(func(_ context.Context, s sys.System) []Result {
		_, _ = s.Stat("/link")
		return []Result{PassR("x", "ok")}
	})(t.Context(), s)
	if link[0].Status != Incomplete || !slices.Contains(link[0].Evidence, "/link") {
		t.Errorf("link into a closed folder: %+v", link)
	}
	look := func(r Result) Result {
		return careful(func(_ context.Context, s sys.System) []Result {
			_, _ = s.Glob("/opt/*/.env")
			return []Result{r}
		})(t.Context(), s)[0]
	}
	if r := look(PassR("x", "ok")); r.Status != Incomplete || !slices.Contains(r.Evidence, "/opt/shut") {
		t.Errorf("a search does not name the closed folder: %+v", r)
	}
	// The folder exists, but nothing says that it holds what the check looks for.
	if r := look(SkipR("x", "Nothing found")); r.Status != Skip || !strings.HasSuffix(r.Message, notSeen) {
		t.Errorf("a Skip after a search: %+v", r)
	}
}
