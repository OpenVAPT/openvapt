package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/sys"
)

func TestInventoryOnlyWhenAsked(t *testing.T) {
	o := Options{Only: []string{"NET-LSN-001"}}
	if r := Run(context.Background(), lab.Vulnerable(), o); r.Inventory != nil {
		t.Error("an inventory was collected that nobody asked for")
	}
	o.Inventory = true
	inv := Run(context.Background(), lab.Vulnerable(), o).Inventory
	if inv == nil || inv.OS == "" || len(inv.Gaps) != 0 {
		t.Fatalf("%+v", inv)
	}
	seen := map[string]bool{}
	for _, p := range inv.Packages {
		eco, _, _ := strings.Cut(p.Ecosystem, ":")
		seen[eco] = true
	}
	for _, eco := range []string{"Ubuntu", "npm", "PyPI", "RubyGems", "WordPress"} {
		if !seen[eco] {
			t.Errorf("no %s package in %v", eco, inv.Packages)
		}
	}
}

// What could not be read is said, without a path.
func TestInventorySaysWhatIsMissing(t *testing.T) {
	f := lab.Vulnerable()
	f.IncompleteFiles = map[string]bool{"/var/lib/dpkg/status": true}
	f.Files["/var/www/shop/theme/yarn.lock"] = "<<<<<<< HEAD\n"
	inv := Run(context.Background(), f, Options{Only: []string{"NET-LSN-001"}, Inventory: true}).Inventory
	if len(inv.Gaps) != 2 || strings.Contains(strings.Join(inv.Gaps, ""), "/") {
		t.Errorf("%q", inv.Gaps)
	}
	inv = Run(context.Background(), &sys.Fake{}, Options{Only: []string{"NET-LSN-001"}, Inventory: true}).Inventory
	if len(inv.Gaps) == 0 || len(inv.Packages) != 0 {
		t.Errorf("an unreadable machine: %+v", inv)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if inv = inventory(ctx, lab.Vulnerable(), nil, 1); len(inv.Gaps) == 0 {
		t.Error("a cancelled search counts as whole")
	}
}
