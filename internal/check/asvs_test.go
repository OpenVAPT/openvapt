package check

import (
	"os"
	"strings"
	"testing"
)

// loadIDs reads one of the id lists in testdata: one id per line, lines
// starting with # are comments.
func loadIDs(t *testing.T, name string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			ids[l] = true
		}
	}
	return ids
}

// TestASVSFillOnlyWeb: the ASVS fill table names only web checks, and every
// id in it is a requirement of OWASP ASVS 5.0.0.
func TestASVSFillOnlyWeb(t *testing.T) {
	known := loadIDs(t, "asvs-5.0.0-ids.txt")
	if len(known) != 345 {
		t.Fatalf("ASVS 5.0.0 id list holds %d ids, want 345", len(known))
	}
	for id, ids := range asvsFill {
		if !strings.HasPrefix(id, "WEB-") {
			t.Errorf("%s: ASVS fill is for web checks only", id)
		}
		for _, a := range ids {
			if !known[a] {
				t.Errorf("%s: %q is not an OWASP ASVS 5.0.0 requirement id", id, a)
			}
		}
	}
}

// TestCISTopicSpellings: the safeguard id is read from both the v8 and the
// v8.1 spelling of a CIS topic.
func TestCISTopicSpellings(t *testing.T) {
	for _, topic := range []string{"Firewall (CIS Controls v8 4.4)", "Firewall (CIS Controls v8.1 4.4)"} {
		m := cisInTopic.FindStringSubmatch(topic)
		if m == nil || m[1] != "4.4" {
			t.Errorf("%q: safeguard id not read", topic)
		}
	}
}
