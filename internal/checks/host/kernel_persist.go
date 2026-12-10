package host

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// Whether the kernel hardening in force now is also what the machine will
// boot with, and whether the processor's known flaws are mitigated. Only
// files under /etc, /run, /usr/lib, /proc and /sys are read.

var (
	refSysctlD    = check.Ref{Title: "sysctl.d(5), systemd", URL: "https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html"}
	refSysctl8    = check.Ref{Title: "sysctl(8), Linux man-pages (--system load order)", URL: "https://man7.org/linux/man-pages/man8/sysctl.8.html"}
	refHWVuln     = check.Ref{Title: "Linux kernel documentation, Hardware vulnerabilities", URL: "https://docs.kernel.org/admin-guide/hw-vuln/index.html"}
	refKernelArgs = check.Ref{Title: "Linux kernel documentation, The kernel's command-line parameters", URL: "https://docs.kernel.org/admin-guide/kernel-parameters.html"}
)

// sysctlPersistFiles lists the sysctl configuration files in the order they
// are applied. sysctl.d(5): the *.conf files of /etc/sysctl.d, /run/sysctl.d,
// /usr/local/lib/sysctl.d and /usr/lib/sysctl.d are sorted by file name
// whatever their folder, a file in an earlier folder replaces one of the
// same name in a later folder, and the entry in the file sorted last wins.
// sysctl(8) --system then reads /etc/sysctl.conf last. Where
// /etc/sysctl.d/99-sysctl.conf exists (the usual link to /etc/sysctl.conf)
// the file is already in the sorted list and is not added twice.
func sysctlPersistFiles(s sys.System) []string {
	files := collect.DropIns(s, "/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d")
	for _, f := range files {
		if f == "/etc/sysctl.d/99-sysctl.conf" {
			return files
		}
	}
	return append(files, "/etc/sysctl.conf")
}

// sysctlPersisted returns the last-wins persisted value of every plain key
// (dots as separators), with the file it came from. Lines with wildcards
// are left out: they name a set of interfaces, not one setting.
func sysctlPersisted(ctx context.Context, s sys.System) (vals map[string][2]string, read int, unreadable []string) {
	vals = map[string][2]string{}
	for _, p := range sysctlPersistFiles(s) {
		text, st := readState(ctx, s, p)
		switch st {
		case fileMissing:
			continue
		case fileUnreadable:
			unreadable = append(unreadable, p)
			continue
		}
		read++
		for _, raw := range strings.Split(text, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || line[0] == '#' || line[0] == ';' {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k = strings.TrimPrefix(strings.TrimSpace(k), "-") // "-key" ignores write errors
			if strings.ContainsAny(k, "*?[") {
				continue
			}
			k = strings.ReplaceAll(k, "/", ".")
			vals[k] = [2]string{strings.Join(strings.Fields(v), " "), p}
		}
	}
	return vals, read, unreadable
}

func init() {
	check.Register(&check.Check{
		ID:        "HOST-KRN-032",
		Title:     "Kernel Hardening Settings Differ From the Persisted Configuration",
		Domain:    check.DomainHost,
		Severity:  check.Low,
		Category:  check.CatConfig,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:L",
		Summary:   "Compares the kernel hardening parameters in force now with the values the sysctl configuration files will apply at the next boot.",
		Rationale: "The other kernel checks read the running value. A setting changed by hand with sysctl -w, or overridden by a later file, can differ from what is written down: a hardened value that is not persisted disappears at reboot, and a weak value set at run time hides behind a configuration that looks right. Either way the machine is not in the state its files describe.",
		Detection: "Reads the sysctl configuration in the order it is applied (the *.conf files of /etc/sysctl.d, /run/sysctl.d, /usr/local/lib/sysctl.d and /usr/lib/sysctl.d sorted by file name, a file in an earlier folder replacing one of the same name in a later folder, then /etc/sysctl.conf), keeps the last value given for each parameter, and compares it with /proc/sys for the hardening parameters this tool already checks. A parameter that is persisted with one value and running with another fails. Lines with wildcards and parameters the kernel does not have are left out. Skipped when no sysctl configuration file exists.",
		Fix:       "Decide which value is right for each listed parameter. Write it to a file such as /etc/sysctl.d/99-hardening.conf (a high number so it sorts last), remove the conflicting line from the file named in the evidence, and apply with  sysctl --system . Then find out what changed the running value.",
		Verify:    "sysctl --system  prints each file as it is applied; then  sysctl <parameter>  matches the last value shown for it.",
		Refs:      []check.Ref{refSysctlD, refSysctl8},
		Standards: check.Standards{CWE: []string{"CWE-1188"}, NIST: []string{"CM-6", "CM-3"}, CISTopic: "Kernel parameters are set in both the running and the durable configuration (CIS Controls v8.1 4.1)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			vals, read, unreadable := sysctlPersisted(ctx, s)
			if read == 0 {
				if len(unreadable) > 0 {
					return []check.Result{check.IncompleteR("sysctl.d", "The sysctl configuration files could not be read", unreadable...)}
				}
				return []check.Result{check.SkipR("sysctl.d", "No sysctl configuration file was found")}
			}
			seen := map[string]bool{}
			var drift []string
			compared := 0
			for _, rules := range [][]sysctlRule{sysctlRules, sysctlDepthRules} {
				for _, r := range rules {
					pv, ok := vals[r.key]
					if !ok || seen[r.key] {
						continue
					}
					seen[r.key] = true
					running, err := collect.Sysctl(s, r.key)
					if err != nil {
						continue
					}
					compared++
					if strings.Join(strings.Fields(running), " ") != pv[0] {
						drift = append(drift, fmt.Sprintf("%s: running %s, persisted %s (%s)", r.key, running, pv[0], path.Base(path.Dir(pv[1]))+"/"+path.Base(pv[1])))
					}
				}
			}
			sort.Strings(drift)
			switch {
			case len(drift) > 0:
				return []check.Result{check.FailR("sysctl.d", fmt.Sprintf("%d kernel hardening parameter(s) run with a value other than the persisted one", len(drift)), drift...)}
			case len(unreadable) > 0:
				return []check.Result{check.IncompleteR("sysctl.d", "Some sysctl configuration files could not be read", unreadable...)}
			case compared == 0:
				return []check.Result{check.SkipR("sysctl.d", "The sysctl configuration files set none of the hardening parameters this tool checks")}
			}
			return []check.Result{check.PassR("sysctl.d", fmt.Sprintf("%d persisted hardening parameter(s) match the running kernel", compared))}
		},
	})

	check.Register(&check.Check{
		ID:        "HOST-KRN-033",
		Title:     "CPU Vulnerability Mitigations Missing or Switched Off",
		Domain:    check.DomainHost,
		Severity:  check.Medium,
		Category:  check.CatPatch,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N",
		Summary:   "Checks the kernel's own report of processor flaws such as Spectre, Meltdown, MDS and Retbleed for any left unmitigated, and the kernel command line for mitigations=off.",
		Rationale: "These processor flaws let one program read memory that belongs to another program, to the kernel or to another virtual machine on the same host. The kernel mitigates them by default, at some cost in speed, and reports the state of each one. A line reading Vulnerable, or mitigations=off on the command line, means that protection is absent, which matters most where untrusted code or other tenants share the processor.",
		Detection: "Reads every file in /sys/devices/system/cpu/vulnerabilities (each holds Not affected, Mitigation: ..., or Vulnerable ...) and fails on any that starts with Vulnerable. Reads /proc/cmdline and fails when it contains mitigations=off. Skipped when neither can be read, as on kernels older than 4.15.",
		Fix:       "Remove mitigations=off (and options such as nospectre_v2, nopti or mds=off) from GRUB_CMDLINE_LINUX in /etc/default/grub, regenerate the boot configuration (update-grub or grub2-mkconfig) and reboot. Install the current kernel and the processor microcode package (intel-microcode or amd64-microcode, microcode_ctl on the RHEL family). In a virtual machine some entries can only be fixed on the host: ask the provider. Caution: mitigations cost some performance; measure before and after on heavily loaded machines.",
		Verify:    "grep -r . /sys/devices/system/cpu/vulnerabilities/  shows no line starting with Vulnerable;  cat /proc/cmdline  has no mitigations=off.",
		Refs:      []check.Ref{refHWVuln, refKernelArgs},
		Standards: check.Standards{CWE: []string{"CWE-203", "CWE-1188"}, NIST: []string{"SI-2", "SC-39", "CM-6"}, CISTopic: "Keep processor vulnerability mitigations enabled (CIS Controls v8.1 7.3)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			files, _ := s.Glob("/sys/devices/system/cpu/vulnerabilities/*")
			sort.Strings(files)
			var bad []string
			read := 0
			for _, f := range files {
				text, st := readState(ctx, s, f)
				if st != fileRead {
					continue
				}
				read++
				if v := strings.TrimSpace(text); strings.HasPrefix(v, "Vulnerable") {
					bad = append(bad, path.Base(f)+": "+v)
				}
			}
			cmdline, st := readState(ctx, s, "/proc/cmdline")
			if st == fileRead {
				for _, arg := range strings.Fields(cmdline) {
					if arg == "mitigations=off" {
						bad = append(bad, "/proc/cmdline: mitigations=off switches every optional CPU mitigation off")
					}
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("cpu", "The kernel reports unmitigated processor vulnerabilities", bad...)}
			case read == 0 && st != fileRead:
				return []check.Result{check.SkipR("cpu", "The kernel does not expose its CPU vulnerability report here")}
			case read == 0:
				return []check.Result{check.IncompleteR("cpu", "The kernel command line has no mitigations=off, but /sys/devices/system/cpu/vulnerabilities could not be read")}
			}
			return []check.Result{check.PassR("cpu", fmt.Sprintf("All %d reported processor vulnerabilities are mitigated or do not affect this CPU", read))}
		},
	})
}
