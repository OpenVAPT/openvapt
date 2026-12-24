package collect

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

// Version 1 lock files of npm put addresses and folders where a version
// belongs. They can hold a password or a user name, so none may be kept.
func TestWebInventoryKeepsNoAddress(t *testing.T) {
	const lock = "ansi@1.0.0:\n  version \"1.0.0\"\n"
	yarn := "# yarn lockfile v1\n\n" + lock
	for name, c := range map[string]struct {
		files    map[string]string
		want     string
		complete bool
	}{
		"git address": {map[string]string{"/srv/a/package-lock.json": `{"lockfileVersion":1,"dependencies":{"x":{"version":"git+https://user:word` + "@" + `host.example/x.git#0a1b"},"y":{"version":"1.0.0"}}}`}, "[y 1.0.0]", false},
		"tarball":     {map[string]string{"/srv/a/package-lock.json": `{"lockfileVersion":1,"dependencies":{"x":{"version":"https://host.example/x.tgz"}}}`}, "[]", false},
		"own folder":  {map[string]string{"/srv/a/package-lock.json": `{"lockfileVersion":1,"dependencies":{"x":{"version":"file:/home/someone/x"},"y":{"version":"1.0.0"}}}`}, "[y 1.0.0]", true},
		"odd name":    {map[string]string{"/srv/a/package-lock.json": `{"lockfileVersion":1,"dependencies":{"https://user:word` + "@" + `host.example/x":{"version":"1.0.0"}}}`}, "[]", false},
		"byte order mark": {map[string]string{"/srv/a/requirements.txt": "\ufeffdjango==4.2.1\nrequests==2.31.0\n"},
			"[django 4.2.1 requests 2.31.0]", true},
		"own yarn.lock":            {map[string]string{"/srv/a/yarn.lock": yarn}, "[ansi 1.0.0]", true},
		"yarn.lock of Drupal core": {map[string]string{"/srv/a/core/yarn.lock": yarn, "/srv/a/core/lib/Drupal.php": ""}, "[]", true},
		"core folder of another":   {map[string]string{"/srv/a/core/yarn.lock": yarn}, "[ansi 1.0.0]", true},
		"below Composer":           {map[string]string{"/srv/a/vendor/x/y/yarn.lock": yarn, "/srv/a/vendor/autoload.php": ""}, "[]", true},
		"below Bundler":            {map[string]string{"/srv/a/vendor/bundle/ruby/x/yarn.lock": yarn}, "[]", true},
		"a folder named vendor":    {map[string]string{"/srv/vendor/shop/yarn.lock": yarn}, "[ansi 1.0.0]", true},
		"vendor in vendor":         {map[string]string{"/srv/vendor/vendor/x/yarn.lock": yarn, "/srv/vendor/vendor/autoload.php": ""}, "[]", true},
		"egg-info": {map[string]string{"/srv/v/lib/python3.9/site-packages/PyYAML-5.3.1-py3.9.egg-info/PKG-INFO": "", "/srv/v/lib/python3.9/site-packages/six-1.16.0.dist-info/METADATA": ""},
			"[six 1.16.0]", false},
		"egg-info of a source folder": {map[string]string{"/srv/v/src/tool.egg-info/PKG-INFO": ""}, "[]", true},
	} {
		f := &sys.Fake{Files: c.files, Infos: map[string]sys.FileInfo{"/srv": {Path: "/srv", IsDir: true}}}
		for p := range c.files {
			f.Infos[p] = sys.FileInfo{Path: p}
		}
		items, complete := WebInventory(context.Background(), f)
		var got []string
		for _, i := range items {
			got = append(got, i.Package+" "+i.Version)
		}
		slices.Sort(got)
		if fmt.Sprint(got) != c.want || complete != c.complete {
			t.Errorf("%s: %v complete=%v, want %s complete=%v", name, got, complete, c.want, c.complete)
		}
	}
}

// The limit on libraries must not let an address through that holds a password.
func TestLibraryLimitKeepsTheFilter(t *testing.T) {
	defer func(n int) { maxLibraries = n }(maxLibraries)
	maxLibraries = 3
	files := map[string]string{
		"/srv/a/composer.lock":    `{"packages":[{"name":"x/y","version":"https://bob:word` + "@" + `git.example.test/x"},{"name":"x/z","version":"1.0"}]}`,
		"/srv/b/requirements.txt": "a==1\nb==1\nc==1\nd==1\n",
		"/srv/c/requirements.txt": "late==1\n",
	}
	f := &sys.Fake{Files: files, Infos: map[string]sys.FileInfo{"/srv": {Path: "/srv", IsDir: true}}}
	for p := range files {
		f.Infos[p] = sys.FileInfo{Path: p}
	}
	items, complete := WebInventory(context.Background(), f)
	if complete || len(items) != 5 {
		t.Errorf("complete %v, %+v", complete, items)
	}
	for _, i := range items {
		if strings.Contains(i.Version, "word") || i.Package == "late" {
			t.Errorf("kept %+v", i)
		}
	}
}
