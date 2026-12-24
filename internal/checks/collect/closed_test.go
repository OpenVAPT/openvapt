package collect

import (
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

// shut is a system with folders that the user running the scan may not list.
type shut struct {
	*sys.Fake
	folders []string
}

func (s *shut) Glob(pattern string) ([]string, error) {
	var closed []string
	for _, f := range s.folders {
		for d := path.Dir(pattern); d != "/"; d = path.Dir(d) {
			if ok, _ := path.Match(d, f); ok {
				closed = append(closed, f)
			}
		}
	}
	m, err := s.Fake.Glob(pattern)
	if len(closed) > 0 {
		return m, &sys.ClosedError{Folders: closed}
	}
	return m, err
}

// These readers work on sys.Base, so the wrapper around every check cannot see
// what they were refused: each has to say so itself.
func TestSharedReadersReportWhatTheyWereRefused(t *testing.T) {
	site := "server { listen 80; server_name shop.example; root /srv/shop; }\n"
	f := &sys.Fake{Files: map[string]string{"/etc/nginx/sites-enabled/shop": site}, Denied: map[string]bool{"/etc/nginx/sites-enabled/shop": true}}
	if g := WebGaps(f); !strings.Contains(strings.Join(g, " "), "/etc/nginx/sites-enabled/shop") {
		t.Errorf("website file: %q", g)
	}

	unit := map[string]string{"/etc/systemd/system/shop.service": "[Service]\nExecStart=/srv/shop\n"}
	if u := Units(t.Context(), &sys.Fake{Files: unit}); len(u) != 1 || !u[0].Complete {
		t.Errorf("open unit: %+v", u)
	}
	if u := Units(t.Context(), &shut{&sys.Fake{Files: unit}, []string{"/etc/systemd/system/shop.service.d"}}); len(u) != 1 || u[0].Complete {
		t.Errorf("unit with a closed drop-in folder: %+v", u)
	}

	proc := &sys.Fake{Links: map[string]string{
		"/proc/1/exe": "/sbin/init", "/proc/20/exe": "/usr/sbin/nginx", "/proc/20/fd/3": "socket:[77]"}}
	if o, gap := SocketOwners(t.Context(), proc); len(o["77"]) != 1 || gap != "" {
		t.Errorf("open process: %v, %q", o, gap)
	}
	if _, gap := SocketOwners(t.Context(), &shut{proc, []string{"/proc/20/fd"}}); gap == "" {
		t.Error("a process whose open files may not be listed gives no gap")
	}
}

func TestProjectGapNamesTheClosedFolder(t *testing.T) {
	for _, c := range []struct {
		folders []string
		want    string
	}{
		{[]string{"/opt/containerd", "/home/lost+found"}, ""},
		{[]string{"/opt/shop", "/opt/containerd"}, "/opt/shop"},
	} {
		_, gap := ProjectFiles(t.Context(), &shut{&sys.Fake{}, c.folders}, ".env")
		if c.want == "" && gap != "" || !strings.HasSuffix(gap, c.want) || strings.Contains(gap, "containerd") {
			t.Errorf("%q: %q", c.folders, gap)
		}
	}
	if !slices.Contains(sys.ClosedFolders(fs.ErrPermission, "/x"), "/x") {
		t.Error("a plain refusal is not named")
	}
}

// A unit that is a link into a closed folder is named as not read.
func TestUnitLinkIntoAClosedFolder(t *testing.T) {
	p := "/etc/systemd/system/shop.service"
	f := &sys.Fake{Files: map[string]string{p: ""}, Infos: map[string]sys.FileInfo{p: {Path: p, Mode: fs.ModeSymlink, Refused: true}}}
	if g := UnitsGap(t.Context(), f, true); !strings.Contains(strings.Join(g, " "), p) {
		t.Errorf("%q", g)
	}
}
