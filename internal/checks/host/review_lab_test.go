package host

import (
	"context"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/lab"
)

// reviewIDs are the checks added in the host review of 2026-12-09.
var reviewIDs = []string{
	"HOST-FS-023", "HOST-FS-024", "HOST-SSH-014", "HOST-SSH-015", "HOST-SSH-016", "HOST-SUDO-002", "HOST-SUDO-003",
	"HOST-KRN-032", "HOST-KRN-033", "HOST-BOOT-009", "HOST-BOOT-010", "HOST-AUD-012", "HOST-AUD-013", "HOST-MAC-002", "HOST-CRYPTO-001",
}

// Each new check must fail on the vulnerable lab and reach a real pass, not
// a skip, on the hardened lab. HOST-SSH-015 is informational and its
// vulnerable lab runs OpenSSH 7.6, which has no hybrid method to offer.
func TestReviewChecksLabPair(t *testing.T) {
	for _, id := range reviewIDs {
		c := check.Get(id)
		if c == nil {
			t.Fatalf("%s is not registered", id)
		}
		v := c.Run(context.Background(), lab.Vulnerable())
		h := c.Run(context.Background(), lab.Hardened())
		if id != "HOST-SSH-015" && (len(v) != 1 || v[0].Status != check.Fail) {
			t.Errorf("%s: vulnerable lab should fail, got %+v", id, v)
		}
		if len(h) != 1 || h[0].Status != check.Pass {
			t.Errorf("%s: hardened lab should pass, got %+v", id, h)
		}
	}
	// Existing checks whose hardened fixture this review had to add.
	for _, id := range []string{"HOST-BOOT-001", "HOST-MAC-001", "HOST-SUDO-001", "HOST-USR-003"} {
		if h := check.Get(id).Run(context.Background(), lab.Hardened()); len(h) != 1 || h[0].Status != check.Pass {
			t.Errorf("%s: hardened lab should pass, got %+v", id, h)
		}
		if v := check.Get(id).Run(context.Background(), lab.Vulnerable()); len(v) == 0 || v[0].Status != check.Fail {
			t.Errorf("%s: vulnerable lab should fail, got %+v", id, v)
		}
	}
}
