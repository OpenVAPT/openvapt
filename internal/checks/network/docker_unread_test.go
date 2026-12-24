package network

import (
	"io/fs"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func TestDockerChainsThatWereNotRead(t *testing.T) {
	const names = "/proc/net/ip_tables_names"
	docker := map[string]sys.FileInfo{"/var/run/docker.sock": {Path: "/var/run/docker.sock", Mode: fs.ModeSocket | 0o660}}
	for _, c := range []struct {
		name string
		f    *sys.Fake
		want check.Status
	}{
		{"without root", &sys.Fake{Infos: docker, Denied: map[string]bool{names: true}}, check.Incomplete},
		{"no iptables command", &sys.Fake{Infos: docker, Files: map[string]string{names: "filter\n"}}, check.Incomplete},
		{"no tables loaded", &sys.Fake{Infos: docker}, check.Pass},
		{"no Docker", &sys.Fake{Denied: map[string]bool{names: true}}, check.Pass},
	} {
		if r := check.Get("NET-FW-005").Run(t.Context(), c.f); r[0].Status != c.want {
			t.Errorf("%s: %s %s", c.name, r[0].Status, r[0].Message)
		}
	}
}
