package vulndb

import "testing"

// An Ubuntu Pro row counts, and a server with that build is clear even while
// the public archive has another fix.
func TestUbuntuProRows(t *testing.T) {
	const eco = "Ubuntu:24.04:LTS"
	row := func(pro bool, fixed string) Affected {
		ev := []Event{{Introduced: "0"}}
		if fixed != "" {
			ev = append(ev, Event{Fixed: fixed})
		}
		return Affected{Ecosystem: eco, Package: "tomcat10", Pro: pro, Ranges: []Range{{Type: "ECOSYSTEM", Events: ev}}}
	}
	both := []Affected{row(false, "10.1.61-0ubuntu1"), row(true, "10.1.16-1ubuntu0.1~esm1")}
	for _, c := range []struct {
		name     string
		rows     []Affected
		version  string
		affected bool
		fix      string
		pro      bool
	}{
		{"only Pro, plain build", []Affected{row(true, "10.1.16-1ubuntu0.1~esm1")}, "10.1.16-1", true, "10.1.16-1ubuntu0.1~esm1", true},
		{"only Pro, fixed build", []Affected{row(true, "10.1.16-1ubuntu0.1~esm1")}, "10.1.16-1ubuntu0.1~esm1", false, "", false},
		{"only Pro, later plain build", []Affected{row(true, "10.1.16-1ubuntu0.1~esm1")}, "10.1.20-1", false, "", false},
		{"both, plain build", both, "10.1.16-1", true, "10.1.61-0ubuntu1", false},
		{"both, plain build above the Pro fix", both, "10.1.30-1", true, "10.1.61-0ubuntu1", false},
		{"both, Pro build", both, "10.1.16-1ubuntu0.1~esm1", false, "", false},
		{"both, older Pro build", both, "10.1.16-0ubuntu1~esm1", true, "10.1.61-0ubuntu1", false},
		{"both, public fix", both, "10.1.61-0ubuntu1", false, "", false},
		{"public without a fix, plain build", []Affected{row(false, ""), row(true, "10.1.16-1ubuntu0.1~esm1")}, "10.1.16-1", true, "10.1.16-1ubuntu0.1~esm1", true},
		{"public without a fix, Pro build", []Affected{row(false, ""), row(true, "10.1.16-1ubuntu0.1~esm1")}, "10.1.16-1ubuntu0.1~esm2", false, "", false},
		{"no fix anywhere", []Affected{row(true, "")}, "10.1.16-1ubuntu0.1~esm1", true, "", false},
	} {
		a := Advisory{ID: "UBUNTU-CVE-1", Affected: c.rows}
		if got := len((Snapshot{Advisories: []Advisory{a}}).Match(eco, "tomcat10", c.version)) == 1; got != c.affected {
			t.Errorf("%s: affected %v", c.name, got)
		}
		if !c.affected {
			continue
		}
		if fix, pro := FixedVersion(a, eco, "tomcat10", c.version, ""); fix != c.fix || pro != c.pro {
			t.Errorf("%s: fixed in %q, pro %v", c.name, fix, pro)
		}
	}
}
