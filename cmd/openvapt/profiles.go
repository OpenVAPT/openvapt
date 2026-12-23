package main

import "strings"

// profile is a named group of checks for --profile. Every entry is a check id
// or prefix, as --only takes them.
type profile struct {
	Name string
	Only []string
}

var profiles = []profile{
	{"accounts", []string{"HOST-USR-", "HOST-PWD-", "HOST-PAM-", "HOST-SUDO-", "HOST-KRB-", "HOST-SSH-"}},
	{"containers", []string{"HOST-CTR-", "HOST-DKR-", "HOST-K8S-", "HOST-CVE-005", "NET-FW-005"}},
	{"network", []string{"NET-", "HOST-SSH-"}},
	{"updates", []string{"HOST-UPD-", "HOST-PKG-", "HOST-OS-", "HOST-CVE-", "WEB-CVE-"}},
	{"web", []string{"WEB-", "NET-TLS-", "NET-APP-"}},
}

func findProfile(name string) *profile {
	for i := range profiles {
		if profiles[i].Name == name {
			return &profiles[i]
		}
	}
	return nil
}

func profileNames() string {
	names := make([]string, len(profiles))
	for i, p := range profiles {
		names[i] = p.Name
	}
	return strings.Join(names, ", ")
}
