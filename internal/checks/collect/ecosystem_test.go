package collect

import (
	"context"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

// The os-release fields are the ones each vendor ships.
func TestEcosystemRedHatAndSUSE(t *testing.T) {
	const suse16 = "NAME=\"SLES\"\nVERSION=\"16.0\"\nVERSION_ID=\"16.0\"\nID=\"sles\"\nID_LIKE=\"suse opensuse\"\nCPE_NAME=\"cpe:/o:suse:sles:16:16.0\"\n"
	for _, c := range []struct {
		name, osRelease, want string
		gap                   bool
	}{
		{"RHEL 8", "NAME=\"Red Hat Enterprise Linux\"\nVERSION=\"8.10 (Ootpa)\"\nID=\"rhel\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"8.10\"\nPLATFORM_ID=\"platform:el8\"\n", "Red Hat:enterprise_linux:8", false},
		{"RHEL 9", "NAME=\"Red Hat Enterprise Linux\"\nVERSION=\"9.6 (Plow)\"\nID=\"rhel\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.6\"\n", "Red Hat:enterprise_linux:9", false},
		{"RHEL 10", "NAME=\"Red Hat Enterprise Linux\"\nVERSION=\"10.0 (Coughlan)\"\nID=\"rhel\"\nID_LIKE=\"centos fedora\"\nVERSION_ID=\"10.0\"\n", "Red Hat:enterprise_linux:10", false},
		{"RHEL CoreOS", "ID=\"rhel\"\nVERSION_ID=\"9.6\"\nVARIANT_ID=\"coreos\"\n", "", true},
		{"CentOS Stream 9", "NAME=\"CentOS Stream\"\nVERSION=\"9\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"9\"\n", "", true},
		{"Oracle Linux", "ID=\"ol\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.6\"\n", "", true},
		{"SLES 12 SP5", "NAME=\"SLES\"\nVERSION=\"12-SP5\"\nVERSION_ID=\"12.5\"\nID=\"sles\"\n", "SUSE:Linux Enterprise 12 SP5", false},
		{"SLES for SAP 12 SP2", "NAME=\"SLES_SAP\"\nVERSION=\"12-SP2\"\nVERSION_ID=\"12.2\"\nID=\"sles_sap\"\n", "SUSE:Linux Enterprise 12 SP2", false},
		{"SLES for SAP 12 GA", "VERSION_ID=\"12.0.1\"\nID=\"sles_sap\"\n", "", true},
		{"SLES 15 GA", "VERSION=\"15\"\nVERSION_ID=\"15\"\nID=\"sles\"\n", "SUSE:Linux Enterprise 15", false},
		{"SLES 15 SP6", "NAME=\"SLES\"\nVERSION=\"15-SP6\"\nVERSION_ID=\"15.6\"\nID=\"sles\"\nID_LIKE=\"suse\"\n", "SUSE:Linux Enterprise 15 SP6", false},
		{"SLED 15 SP7", "NAME=\"SLED\"\nVERSION=\"15-SP7\"\nVERSION_ID=\"15.7\"\nID=\"sled\"\nID_LIKE=\"suse\"\n", "SUSE:Linux Enterprise 15 SP7", false},
		{"SLES 16", suse16 + "VARIANT_ID=\"server\"\nSUSE_SUPPORT_PRODUCT=\"SUSE Linux Enterprise Server\"\nSUSE_SUPPORT_PRODUCT_VERSION=\"16.0\"\n", "SUSE:Linux Enterprise 16.0", false},
		{"SLES for SAP 16", suse16 + "VARIANT_ID=\"server-sap\"\nSUSE_SUPPORT_PRODUCT=\"SUSE Linux Enterprise Server for SAP applications\"\n", "SUSE:Linux Enterprise 16.0", false},
		{"SUSE Linux Micro 6.2 reports the SLES 16.0 ID", suse16 + "VARIANT_ID=\"transactional\"\nSUSE_SUPPORT_PRODUCT=\"SUSE Linux Micro\"\nSUSE_SUPPORT_PRODUCT_VERSION=\"6.2\"\n", "SUSE:Linux Micro 6.2", false},
		{"transactional without a product", suse16 + "VARIANT_ID=\"transactional\"\n", "", true},
		{"unknown variant of 16", suse16 + "VARIANT_ID=\"desktop\"\n", "", true},
		{"SLE Micro 5.1", "NAME=\"SLE Micro\"\nVERSION_ID=\"5.1\"\nID=\"suse-microos\"\nID_LIKE=\"suse\"\n", "SUSE:Linux Enterprise Micro 5.1", false},
		{"SLE Micro 5.5", "NAME=\"SLE Micro\"\nVERSION_ID=\"5.5\"\nID=\"sle-micro\"\nID_LIKE=\"suse\"\n", "SUSE:Linux Enterprise Micro 5.5", false},
		{"SL Micro 6.0", "NAME=\"SL-Micro\"\nVERSION_ID=\"6.0\"\nID=\"sl-micro\"\nID_LIKE=\"suse\"\n", "SUSE:Linux Micro 6.0", false},
		{"openSUSE Leap 15.6", "NAME=\"openSUSE Leap\"\nVERSION=\"15.6\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"\n", "openSUSE:Leap 15.6", false},
		{"openSUSE Leap 16.0", "NAME=\"openSUSE Leap\"\nVERSION=\"16.0\"\nID=\"opensuse-leap\"\nVERSION_ID=\"16.0\"\n", "openSUSE:Leap 16.0", false},
		{"openSUSE Tumbleweed", "NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\nVERSION_ID=\"20240823\"\n", "", true},
		{"openSUSE Leap Micro", "ID=\"opensuse-leap-micro\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"5.5\"\n", "", true},
		{"no os-release", "", "", false},
	} {
		m := OSRelease(&sys.Fake{Files: map[string]string{"/etc/os-release": c.osRelease}})
		if got := Ecosystem(m); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if gap := ReleaseGap(m); (gap != "") != c.gap {
			t.Errorf("%s: gap %q", c.name, gap)
		}
	}
}

func TestRPMInventoryRedHatAndSUSE(t *testing.T) {
	const (
		short = "rpm -qa --qf %{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"
		long  = "rpm -qa --qf %{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n"
	)
	rhel := &sys.Fake{Files: map[string]string{"/etc/os-release": "ID=rhel\nVERSION_ID=8.10\n"}, Commands: map[string]string{
		long: "npm\t1:8.19-1.module+el8+1+a\tnodejs-18.1-1.module+el8+1+a.src.rpm\tnodejs:18:8060:abc\nbash\t0:4.4-1.el8\tbash-4.4-1.el8.src.rpm\t(none)\n"}}
	items, ok := HostInventory(context.Background(), rhel)
	if !ok || len(items) != 2 || items[0].Stream != "nodejs:18" || items[0].Source != "nodejs" || items[1].Stream != "" {
		t.Fatalf("%v %+v", ok, items)
	}
	if n := items[0].Names(); len(n) != 1 || n[0] != [2]string{"npm", "1:8.19-1.module+el8+1+a"} {
		t.Errorf("Red Hat names binary packages, so the source must not be compared: %v", n)
	}
	// The rpm of SUSE releases 12 and 15 refuses the module label field.
	suse := &sys.Fake{Files: map[string]string{"/etc/os-release": "ID=sles\nVERSION_ID=15.6\n"}, Commands: map[string]string{short: "cups-client\t0:2.2.7-1\n"}}
	items, ok = HostInventory(context.Background(), suse)
	if !ok || len(items) != 1 || items[0].Ecosystem != "SUSE:Linux Enterprise 15 SP6" || !items[0].BinaryOnly {
		t.Fatalf("%v %+v", ok, items)
	}
}

// A dpkg layer without os-release must not take the release of an rpm layer.
func TestLayerNeverUsesRPMRelease(t *testing.T) {
	s := &sys.Fake{Files: map[string]string{
		layerBase + "/aaa/diff/etc/os-release":      "ID=rhel\nVERSION_ID=9.6\n",
		layerBase + "/bbb/diff/var/lib/dpkg/status": "Package: foo\nStatus: install ok installed\nVersion: 1\n\n",
	}}
	if items, found, complete := LayerInventory(context.Background(), s); !found || complete || len(items) != 0 {
		t.Errorf("found %v complete %v items %v", found, complete, items)
	}
}
