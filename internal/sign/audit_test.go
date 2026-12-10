package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/report"
)

func signedReport(t *testing.T) (*report.Report, ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	r := &report.Report{Schema: report.SchemaVersion, Findings: []report.Finding{{ID: "X-1", Status: "fail", Severity: "high"}}}
	r.Summarise()
	if err := Sign(r, priv); err != nil {
		t.Fatal(err)
	}
	return r, pub
}

// m5b: reports carry and accept the full SHA-256 fingerprint; the old short
// id still works as a prefix and is flagged for a warning.
func TestKeyFingerprintAndShortID(t *testing.T) {
	r, pub := signedReport(t)
	fp := Fingerprint(pub)
	if len(fp) != 64 || r.Integrity.KeyID != fp || KeyID(pub) != fp[:16] {
		t.Fatalf("fingerprint %q, report key id %q", fp, r.Integrity.KeyID)
	}
	spaced := strings.ToUpper(fp[:32]) + " " + fp[32:]
	for _, ok := range []string{fp, spaced, fp[:16], fp[:20], fp[:63]} {
		if err := Verify(r, ok); err != nil {
			t.Errorf("--key-id %q should match: %v", ok, err)
		}
	}
	other := "0" + fp[1:]
	if fp[0] == '0' {
		other = "1" + fp[1:]
	}
	for _, bad := range []string{other, other[:16], fp[:15], fp[:8], "zz" + fp[2:], fp + "00", "0000000000000000"} {
		if err := Verify(r, bad); err == nil {
			t.Errorf("--key-id %q must not match", bad)
		}
	}
	for id, short := range map[string]bool{fp: false, spaced: false, fp[:16]: true, fp[:40]: true, "": false, fp[:8]: false} {
		if IsShortKeyID(id) != short {
			t.Errorf("IsShortKeyID(%q) != %v", id, short)
		}
	}
	// A report written by an older release (16 character key id) still verifies.
	r.Integrity.KeyID = fp[:16]
	if err := Verify(r, fp); err != nil {
		t.Errorf("older report with a short key id: %v", err)
	}
	// The printed key id is outside the signed bytes; it must belong to the key.
	r.Integrity.KeyID = other
	if err := Verify(r, ""); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Errorf("a forged printed key id must be refused, got %v", err)
	}
}

// m5c: the legacy digest (no format value) still verifies until its
// documented removal, and the code and the document name the same version.
func TestLegacyDigestStillVerifiesAndRemovalIsDocumented(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	r := &report.Report{Schema: report.SchemaVersion, Findings: []report.Finding{{ID: "X-1", Status: "fail", Severity: "high"}}}
	r.Summarise()
	d, err := digest(r, "")
	if err != nil {
		t.Fatal(err)
	}
	r.Integrity = &report.Integrity{Algorithm: "ed25519", SHA256: hexs(d), PublicKey: b64(pub), KeyID: KeyID(pub), Signature: b64(ed25519.Sign(priv, d))}
	if err := Verify(r, ""); err != nil {
		t.Fatalf("legacy digest must still verify: %v", err)
	}
	src, err := os.ReadFile("sign.go")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "REPORT_SIGNING.md"))
	if err != nil {
		t.Fatal(err)
	}
	const removal = "v1.0.0"
	if !bytes.Contains(src, []byte("deleted in "+removal)) || !bytes.Contains(doc, []byte("removed in "+removal)) {
		t.Errorf("the legacy digest needs the same removal version (%s) in sign.go and docs/REPORT_SIGNING.md", removal)
	}
}

// m5a: only report.json is signed, and every place that mentions the
// signature says so.
func TestSignatureScopeIsStatedPlainly(t *testing.T) {
	r, _ := signedReport(t)
	html, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(html, []byte("This HTML page is not signed")) || !bytes.Contains(html, []byte("covers <code>report.json</code> only")) {
		t.Error("report.html must say that it is not signed and that the signature covers report.json only")
	}
	if bytes.Contains(html, []byte("Signed with key")) {
		t.Error("report.html still suggests the page itself is signed")
	}
	if !bytes.Contains(html, []byte(r.Integrity.KeyID)) {
		t.Error("report.html must show the full key fingerprint")
	}
	for _, name := range []string{"REPORT_SIGNING.md", "THREAT_MODEL.md"} {
		doc, err := os.ReadFile(filepath.Join("..", "..", "docs", name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(doc, []byte("covers `report.json` only")) {
			t.Errorf("docs/%s must say the signature covers report.json only", name)
		}
	}
	// Editing the HTML changes nothing a verifier sees: the JSON still verifies.
	j, _ := r.JSON()
	var back report.Report
	if err := json.Unmarshal(j, &back); err != nil || Verify(&back, "") != nil {
		t.Fatal("report.json must verify on its own")
	}
}
