package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseFormats(t *testing.T) {
	got, err := parseFormats(" JSON,html,json, md ,")
	if err != nil || !reflect.DeepEqual(got, []string{"json", "html", "md"}) {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"pdf", "json,xml", "", " , "} {
		_, err := parseFormats(bad)
		var ee *exitError
		if !errors.As(err, &ee) || ee.code != 2 {
			t.Errorf("%q: want usage error exit 2, got %v", bad, err)
		}
	}
}

func TestPrepareLoadsBaselineFirst(t *testing.T) {
	f := scanFlags{formats: "json", baseline: filepath.Join(t.TempDir(), "missing.json")}
	err := f.prepare()
	var ee *exitError
	if !errors.As(err, &ee) || ee.code != 2 || !strings.Contains(err.Error(), "baseline") {
		t.Fatalf("missing baseline must be a usage error before scanning, got %v", err)
	}
}

func TestDefaultOutDirIsPrivateAndTimestamped(t *testing.T) {
	wd, _ := os.Getwd()
	d := t.TempDir()
	if err := os.Chdir(d); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	a, err := defaultOutDir("openvapt-demo-report-")
	if err != nil {
		t.Fatal(err)
	}
	b, err := defaultOutDir("openvapt-demo-report-")
	if err != nil || a == b {
		t.Fatalf("each run needs its own folder: %s %s %v", a, b, err)
	}
	st, _ := os.Stat(a)
	if st.Mode().Perm() != 0o700 || !strings.HasPrefix(filepath.Base(a), "openvapt-demo-report-20") {
		t.Fatalf("bad folder %s %v", a, st.Mode().Perm())
	}
}

// m7: the dry run does not promise a complete list. It says which
// operations are fixed and names every family that depends on the machine.
func TestDryRunWordingIsHonest(t *testing.T) {
	var f scanFlags
	usage := scanFlagSet(&f).Lookup("dry-run").Usage
	if strings.Contains(usage, "every file, command and request") || !strings.Contains(usage, "fixed") || !strings.Contains(usage, "patterns") {
		t.Errorf("--dry-run help overclaims or hides the patterns: %q", usage)
	}
	text := dryRunIntro + dryRunPatterns
	for _, want := range []string{
		"nothing will be read or executed", "Fixed", "depend on",
		"web document root", "EnvironmentFile=", "sshd -T -C", "GET requests to 127.0.0.1", "Host name of each site",
		"glob pattern", "systemctl is-active <unit>", "handshakes with 127.0.0.1",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("dry run text does not mention %q", want)
		}
	}
	for _, bad := range []string{"every file, command and request", "Every operation above", "--", "—", "–", "secure", "guarantee"} {
		if strings.Contains(text, bad) {
			t.Errorf("dry run text contains %q", bad)
		}
	}
}
