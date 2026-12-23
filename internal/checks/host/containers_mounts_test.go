package host

import (
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
)

// Docker keeps -v mounts in Binds and --mount ones in Mounts. Reading only
// the first let a container that mounts the host root pass.
func TestContainerMountsFromBothFields(t *testing.T) {
	for _, tc := range []struct {
		name, hostcfg string
		want          check.Status
		evidence      string
	}{
		{"socket in Binds", `{"Binds": ["/var/run/docker.sock:/var/run/docker.sock"]}`, check.Fail, "docker.sock"},
		{"host root in Mounts", `{"Mounts": [{"Type": "bind", "Source": "/", "Target": "/host"}]}`, check.Fail, "/host"},
		{"etc with a trailing slash in Mounts", `{"Mounts": [{"Type": "bind", "Source": "/etc/", "Target": "/x"}]}`, check.Fail, "/etc mounted"},
		{"containerd socket", `{"Binds": ["/run/containerd/containerd.sock:/c.sock:ro"]}`, check.Fail, "containerd"},
		{"shared propagation in Binds", `{"Binds": ["/srv/data:/data:rw,rshared"]}`, check.Fail, "rshared"},
		{"shared propagation in Mounts", `{"Mounts": [{"Type": "bind", "Source": "/srv/data", "Target": "/data", "BindOptions": {"Propagation": "shared"}}]}`, check.Fail, "shared"},
		{"private propagation", `{"Mounts": [{"Type": "bind", "Source": "/srv/data", "Target": "/data", "BindOptions": {"Propagation": "rprivate"}}]}`, check.Pass, ""},
		{"one file under /etc", `{"Binds": ["/etc/localtime:/etc/localtime:ro"]}`, check.Pass, ""},
		{"password hashes", `{"Binds": ["/etc/shadow:/s:ro"]}`, check.Fail, "/etc/shadow"},
		{"root's SSH keys", `{"Binds": ["/root/.ssh:/k:ro"]}`, check.Fail, "/root/.ssh"},
		{"system programs", `{"Binds": ["/usr/bin:/b"]}`, check.Fail, "/usr/bin"},
		{"certificates", `{"Binds": ["/etc/ssl/certs:/etc/ssl/certs:ro"]}`, check.Pass, ""},
		{"named volume called etc", `{"Binds": ["etc:/etc/app"], "Mounts": [{"Type": "volume", "Source": "root", "Target": "/data"}]}`, check.Pass, ""},
	} {
		got := run(t, "HOST-CTR-004", dockerFake("{}", tc.hostcfg, "{}"))
		if got.Status != tc.want || !strings.Contains(strings.Join(got.Evidence, "\n"), tc.evidence) {
			t.Errorf("%s: got %s %v, want %s with %q", tc.name, got.Status, got.Evidence, tc.want, tc.evidence)
		}
	}
}

func TestContainerIsolationFields(t *testing.T) {
	for _, tc := range []struct {
		name, daemon, hostcfg string
		want                  check.Status
	}{
		{"capability with the CAP_ prefix", "{}", `{"CapAdd": ["CAP_SYS_MODULE"]}`, check.Fail},
		{"capability that reads any file", "{}", `{"CapAdd": ["DAC_READ_SEARCH"]}`, check.Fail},
		{"ordinary capability", "{}", `{"CapAdd": ["NET_BIND_SERVICE"]}`, check.Pass},
		{"host UTS namespace", "{}", `{"UTSMode": "host"}`, check.Fail},
		{"raw disk", "{}", `{"Devices": [{"PathOnHost": "/dev/nvme0n1p1"}]}`, check.Fail},
		{"every device", "{}", `{"Devices": [{"PathOnHost": "/dev/"}]}`, check.Fail},
		{"memory card", "{}", `{"Devices": [{"PathOnHost": "/dev/mmcblk0"}]}`, check.Fail},
		{"software RAID", "{}", `{"Devices": [{"PathOnHost": "/dev/md0"}]}`, check.Fail},
		{"disk by its id", "{}", `{"Devices": [{"PathOnHost": "/dev/disk/by-id/x"}]}`, check.Fail},
		{"graphics card", "{}", `{"Devices": [{"PathOnHost": "/dev/dri"}]}`, check.Pass},
		{"sound card", "{}", `{"Devices": [{"PathOnHost": "/dev/snd"}]}`, check.Pass},
		{"userns host under userns-remap", `{"userns-remap": "default"}`, `{"UsernsMode": "host"}`, check.Fail},
		{"userns host without userns-remap changes nothing", "{}", `{"UsernsMode": "host"}`, check.Pass},
	} {
		if got := run(t, "HOST-CTR-003", dockerFake(tc.daemon, tc.hostcfg, "{}")); got.Status != tc.want {
			t.Errorf("%s: got %s %v, want %s", tc.name, got.Status, got.Evidence, tc.want)
		}
	}
}

// A container whose configuration cannot be read must not be passed over.
func TestContainerMountsIncompleteWhenOneIsUnreadable(t *testing.T) {
	f := dockerFake("{}", `{"Binds": []}`, "{}")
	f.Files["/var/lib/docker/containers/0123456789abcdef/hostconfig.json"] = "{not json"
	for _, id := range []string{"HOST-CTR-003", "HOST-CTR-004"} {
		if got := run(t, id, f); got.Status != check.Incomplete {
			t.Errorf("%s: got %s, want incomplete", id, got.Status)
		}
	}
}
