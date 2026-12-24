# OpenVAPT

[![CI](https://github.com/OpenVAPT/openvapt/actions/workflows/ci.yml/badge.svg)](https://github.com/OpenVAPT/openvapt/actions/workflows/ci.yml)
[![CodeQL](https://github.com/OpenVAPT/openvapt/actions/workflows/codeql.yml/badge.svg)](https://github.com/OpenVAPT/openvapt/actions/workflows/codeql.yml)
[![Latest release](https://img.shields.io/github/v/release/OpenVAPT/openvapt?include_prereleases&label=release)](https://github.com/OpenVAPT/openvapt/releases)
[![Licence: OpenVAPT SAL 1.3](https://img.shields.io/badge/licence-OpenVAPT%20SAL%201.3-1677ff)](LICENSE)
[![Cite](https://img.shields.io/badge/cite-CITATION.cff-1677ff)](CITATION.cff)
[![Website](https://img.shields.io/badge/website-openvapt.com-1677ff)](https://openvapt.com/)

A free vulnerability assessment tool that you may use on your own Linux servers, including production servers, at your own risk, and an open academic project that shows, in public, how such a tool is designed, built, tested and released.

OpenVAPT runs read-only checks on the Linux machine it is installed on (and only that machine) to **identify** weaknesses in the server, its network exposure and its websites, **evaluate** them with CVSS v3.1 ratings, **propose fixes** with cited sources, and **verify** them. It writes a report to your own disk and is designed never to send data anywhere.

> **Free for personal, business and academic use, on your own servers, including production. Non-commercial. Open, source-available code built by AI Cybersecurity Engineers. Provided as is, without warranty of any kind, 100% at your own risk. Open to anyone, in any country.**
> You may download and use OpenVAPT on computers and servers you own or control (or that your employer owns or controls and has authorised you to assess), for your own use. You may **not** sell it and you may **not** provide any service to anyone else with anything from or produced by OpenVAPT (no consulting, no scanning for clients, no hosted service, no reselling reports), paid or unpaid, even with their permission. It must not be used on high-risk systems, such as medical, aviation, nuclear, transport control or industrial safety systems. The project itself is not a business and accepts no payments or donations. It is provided as is and as available, with no warranty or guarantee, no service level, no support obligation, and no indemnity or insurance cover. To the fullest extent the law allows, the developers accept no responsibility or liability for anything that happens.
>
> **All of OpenVAPT was researched, developed and built by AI Cybersecurity Engineers** (Claude by Anthropic through Claude Code, with reviews of earlier versions, fixes and some checks and components built by OpenAI Codex), directed by the human project owner. It has not been audited by an independent human security expert. The legal documents were drafted by an AI Cybersecurity Engineer and reviewed by a separate AI system acting as the project's legal reviewer; no human lawyer drafted or reviewed them. See [AI-DISCLOSURE.md](AI-DISCLOSURE.md).
>
> AI Cybersecurity Engineers are AI systems (Claude by Anthropic, through Claude Code, and OpenAI Codex) acting in a cyber security engineering role. They are not people, not registered or professional engineers, and provide no professional engineering or security service.

> **Pre-release and unreleased builds.** New versions are released only as Stable. Builds published earlier on the former alpha, beta and release candidate (rc) channels are still pre-release, and a build made from source is an unreleased build: they may be wrong, incomplete or unstable and are used 100% at your own risk. Only Stable builds are full releases, and they too come with no warranty, may be wrong and are used 100% at your own risk. Stable does not mean safe, certified or free of errors.

## Cite OpenVAPT

Using OpenVAPT in research, teaching or a report? Please cite it, with the version you used. The author is the group author "OpenVAPT"; do not add personal names. OpenVAPT has no DOI yet.

The citation always names the exact version, so take it from one of these (each is generated from the same source and kept current by the release pipeline):

- **Your copy of the tool:** `openvapt cite` (APA) or `openvapt cite --format bibtex` (also ieee, harvard, mla, chicago, ris, csl, cff). Every report also ends with a How to Cite block for the version that produced it.
- **GitHub:** the **Cite this repository** button on this page, generated from [CITATION.cff](CITATION.cff). That file is current on the main branch; in a downloaded source archive it names the release before it.
- **Website:** [openvapt.com/cite.html](https://openvapt.com/cite.html), with one-click copy in 14 styles and .bib, .ris and CSL-JSON downloads.

The general form (APA 7) is:

> OpenVAPT. (Year). OpenVAPT: An open academic vulnerability assessment tool (Version X.Y.Z) [Computer software]. https://github.com/OpenVAPT/openvapt

See [CITING.md](CITING.md) for when credit is required under the licence.

## Read and Accept Before Use

Before downloading or running OpenVAPT, read, study and understand the [EULA](EULA.md), [Disclaimer](DISCLAIMER.md), [Acceptable Use Policy](ACCEPTABLE_USE.md), [Licence](LICENSING.md), [Teaching With OpenVAPT](TEACHING.md) and [Citing OpenVAPT](CITING.md). By downloading, building or using it, you acknowledge, agree to and accept every statement below. The tool shows the same statements before every scan and continues only when you type `I ACCEPT`, or when you pass `--accept-terms` for automation, which counts as the same acceptance.

1. I have read, studied and understood the End User Licence Agreement, the Disclaimer, the Acceptable Use Policy, the Licence, the Teaching With OpenVAPT terms and Citing OpenVAPT.
2. I understand that OpenVAPT is an academic, non-commercial project, made for learning and free to use on my own computers and servers, and that it is not a penetration test, an audit, a certification, a service or professional advice.
3. I will download and use OpenVAPT only for my own use, personal or business, and only on computers and servers, including production servers, that I own or control, or that my employer owns or controls and has authorised me to assess.
4. I will not sell OpenVAPT, include it in a product, or use it to provide services of any kind to anyone else, paid or unpaid.
5. I understand that automated results can be wrong or incomplete, and that a report without findings does not prove a system is secure.
6. I acknowledge, agree to and accept that I use OpenVAPT 100% at my own risk, on production servers too, and that I alone am responsible for every risk and every consequence, including damage, data loss, downtime, loss of business, security incidents and legal liability.
7. I agree that OpenVAPT is a free gift, not given in the course of any business, provided as is and as available, without any warranty or guarantee, service level, support obligation, indemnity or insurance cover, and that, to the fullest extent the law allows, the developers and contributors owe me no duty and accept no responsibility or liability of any kind, and I release them from every claim.
8. I am solely responsible for complying with all laws that apply to me wherever I am, including computer misuse, cyber security, data protection and export laws, such as the Computer Fraud and Abuse Act (United States), the Computer Misuse Act 1990 (United Kingdom), Directive 2013/40/EU (European Union) and the Computer Crimes Act 1997 (Malaysia).
9. I understand that OpenVAPT's code, documentation, website and legal texts were researched, developed, built and reviewed by AI Cybersecurity Engineers (AI systems, not people or registered engineers) under the direction of the project owner, may contain mistakes, and have not been audited by a human security expert or drafted or reviewed by a human lawyer.
10. I am at least 18 years old (or the age of majority where I live), or my parent or guardian has read these statements and accepts them for me in their own name; and where I act for an organisation, I am authorised to bind it.

Website: https://openvapt.com (generated from this repository; every check page cites its source file and line numbers). The components, standards and AI tools used are credited in [CREDITS.md](CREDITS.md), and the sources that the checks and the Academy cite are in [SOURCES.md](SOURCES.md).

**Quick links:** [Check Catalogue](https://openvapt.com/checks/) (every check with its source) · [Academy](https://openvapt.com/academy/) (free course) · [FAQ](https://openvapt.com/faq.html) · [Download](https://openvapt.com/download.html) · [Releases feed](https://openvapt.com/feed.xml) · [For Machines and AI](https://openvapt.com/machine-readable.html) (llms.txt, Markdown twins, JSON catalogue, codemeta) · [Support](SUPPORT.md)

## Get OpenVAPT

### Build From Source

**Building from source is the recommended, most transparent way**: you run exactly the code you can read, and it needs nothing but Go (1.26 or newer; `go.mod` pins the 1.26.12 toolchain, which newer Go downloads automatically).

```bash
git clone https://github.com/OpenVAPT/openvapt.git && cd openvapt
go test ./...                                         # unit tests and simulated lab tests
CGO_ENABLED=0 go build -trimpath -o openvapt ./cmd/openvapt
./openvapt terms                                      # read the acknowledgements
./openvapt demo                                       # scan the simulated vulnerable lab (safe, in memory)
./openvapt learn                                      # the OpenVAPT Academy, offline
./openvapt scan --dry-run                             # preview: fixed operations one by one, the rest by pattern
sudo ./openvapt scan                                  # assess this Linux machine; reports go to ~/openvapt-reports/<UTC time>/
```

**Vulnerability snapshot.** The repository embeds only a tiny test fixture in `internal/vulndb/data/`, so a plain source build has no advisory data: `HOST-CVE-001` to `HOST-CVE-005` and `WEB-CVE-001` then report Incomplete (never Pass) where they apply, and `openvapt vulndb` prints `Fixture: true`. To match real advisories, generate the snapshot from the public OSV exports and the CISA KEV feed before building:

```bash
make vulndb                                           # downloads OSV and KEV data, writes internal/vulndb/data/snapshot.json.gz
make build                                            # embeds it
./openvapt vulndb                                     # shows the snapshot date and Fixture: false
```

Release builds run the same generator (see `docs/VULNDB.md`). Every report header shows the snapshot date and age; a snapshot older than 90 days is marked in the header and fails only the Low check `HOST-CVE-003`.

### One-Command Install

One command downloads the Linux binary for your CPU from the latest Stable release, verifies its SHA-256 checksum (always) and its Sigstore signature (when `cosign` is installed), and installs it to `~/.local/bin` without root. When the installed copy was installed with a verified signature, it refuses to replace a newer release with an older one unless you name the release with `--version`. Read [scripts/install.sh](scripts/install.sh) first. There are two ways to run it.

**Download Only** (the default) installs, verifies and prints the next steps. It scans nothing; you scan later with `openvapt scan --dry-run`, then `sudo ~/.local/bin/openvapt scan` (sudo on Ubuntu and others does not look in `~/.local/bin`, so give the path). The installer executes the downloaded binary (to print its version) only when the signature was verified. With the checksum alone it does not run the binary at all: it prints where the file is and how to verify it first.

```bash
curl -fsSL https://raw.githubusercontent.com/OpenVAPT/openvapt/main/scripts/install.sh | sh
```

**Download and Scan** (`--run`) installs, verifies, then scans this machine in the same terminal. Because `--run` executes the downloaded binary (as root with `--sudo`), the installer refuses it unless the signature was verified, with `cosign` or with `gh attestation verify` when the GitHub CLI is signed in; in that case nothing is installed. Setting `OPENVAPT_ALLOW_UNSIGNED_RUN=1` lets `--run` continue on the checksum alone, with a warning, at your own risk. The scan still shows the acknowledgements and waits for you to type `I ACCEPT` (read from the terminal even when the script is piped; the installer never accepts for you, and with no terminal it refuses). It writes every report (HTML, JSON, SARIF, Markdown; `report.json` is signed) to a new folder `~/openvapt-reports/<UTC time>/` (mode 0700), then prints the severity summary, the exit code and what it means, every report path and how to open the HTML report.

```bash
curl -fsSL https://raw.githubusercontent.com/OpenVAPT/openvapt/main/scripts/install.sh | sh -s -- --run
```

Options: `--sudo` (with `--run`) runs only the scan with sudo for full coverage, `--out DIR` chooses a new report folder, `--open` opens `report.html` with `xdg-open` only in a desktop session, `--dry-run` (which executes the downloaded binary, so it needs `cosign` or `OPENVAPT_ALLOW_UNSIGNED_RUN=1`) previews what a scan would read and run without scanning (fixed operations one by one, machine-dependent ones by pattern), `--version vX.Y.Z` pins a release, `--dir DIR` chooses the install folder. With `--channel stable`, the installer stops if no Stable release exists.

The installer downloads only over HTTPS with TLS 1.2 or newer, including redirects. To refuse installation unless the Sigstore signature is verified (instead of continuing with the checksum alone when `cosign` is missing, which the download-only mode otherwise does with a warning), set `OPENVAPT_REQUIRE_SIGNATURE=1`:

```bash
curl -fsSL https://raw.githubusercontent.com/OpenVAPT/openvapt/main/scripts/install.sh | OPENVAPT_REQUIRE_SIGNATURE=1 sh
```

### Verify

**Optional verified binaries.** For machines without Go, each release publishes Linux binaries built only by GitHub Actions through the promotion workflow (promote.yml, after every gate that applied to that release passed), with `SHA256SUMS`, Sigstore signature bundles, build provenance, an SBOM and a source archive. See [docs/REPORT_SIGNING.md](docs/REPORT_SIGNING.md) for the `gh attestation verify` and `cosign verify-blob` commands. You can rebuild the same bytes yourself: check out the tag, copy the published `openvapt-<tag>-vulndb-snapshot.json.gz` over `internal/vulndb/data/snapshot.json.gz`, run `make release VERSION=<tag>` with the Go version named in the published `GO_VERSION.txt` (set `GOTOOLCHAIN`), and compare checksums.

## VAPT Skill for AI Assistants

[skills/openvapt-vapt](skills/openvapt-vapt/SKILL.md) is a free Agent Skills folder that teaches an AI assistant (Claude Code, OpenAI Codex, OpenCode and others that read SKILL.md) to assess and defend a machine you own or control: a scope and authorisation gate, an OpenVAPT scan, read-only manual checks, CVSS scoring, hardening with backups and rollback, a re-scan to check each fix, detection and monitoring, and a report. It is detection and defence only: loopback only, no exploit code, no other hosts. Copy the folder into `~/.claude/skills/` or your project's `.claude/skills/` and keep its LICENSE.md with it. Own Use only: do not bundle it into a product or run it for clients or as a service. It helps reduce risk; it does not make a machine secure. Version 0.2 is included in tagged releases from v0.2.0-alpha.2. Read it online at https://openvapt.com/vapt-skill.html.

## Commands

| Command | Purpose |
|---|---|
| `openvapt scan` | Assess this machine; writes `report.html`, `report.json`, `report.sarif`, `report.md`; `--format` also takes `csv`, `junit` and `cyclonedx` (a list of the packages found) |
| `openvapt demo [vulnerable\|hardened]` | Scan a simulated server, for learning |
| `openvapt demo practice --seed <SEED>` | Scan a practice server generated from a seed, for example a student number |
| `openvapt checks [WORDS] [--domain D] [--severity S] [--json]` | List every check, or search them, for example `openvapt checks ssh root` |
| `openvapt explain <ID>` | Full documentation for one check |
| `openvapt learn [MODULE] [--quiz] [--term WORD]` | The OpenVAPT Academy offline: modules, quizzes and the glossary |
| `openvapt teach courses\|course <ID>\|worksheet <MODULE>\|rubric\|answers --seed <SEED>` | Teacher toolkit: course plans, worksheets, the marking rubric and practice lab answer keys |
| `openvapt plan <report>` | What to fix first, with the fix and how to verify it; `--top`, `--severity`, `--effort`, `--format md` for a checklist |
| `openvapt export <report> --format csv\|junit\|sarif\|html\|md\|json [--out DIR]` | Write a report that already exists in another format: CSV has one row for each result, JUnit XML is for build systems |
| `openvapt history <folder>` | How the results of several reports changed over time; `--format csv` for a spreadsheet |
| `openvapt controls <report>` | The results counted by control: CIS Controls, NIST CSF, NIST SP 800-53, OWASP Top 10 and ASVS. A count, not a compliance statement |
| `openvapt diff <old report> <new report>` | What was fixed, what is new, what is still open, and what could not be confirmed this time |
| `openvapt verify report.json [--key-id FINGERPRINT]` | Confirm a signed report was not edited; `--key-id` takes the signer's 64 character key fingerprint (an older 16 character key id is still accepted as a prefix, with a warning) |
| `openvapt vulndb` | Show the embedded vulnerability snapshot: date, sources and whether it is the test fixture |
| `openvapt cite [--format apa\|ieee\|harvard\|mla\|chicago\|bibtex\|ris\|csl\|cff] [--check ID] [--module ID]` | Print how to cite this exact version, a check or an Academy module |
| `openvapt terms` / `version` | Terms of use, version |
| `openvapt help <command>` | Flags and examples of one command |
| `openvapt man` | Print the manual page: `openvapt man > openvapt.1`, then `man ./openvapt.1` |
| `openvapt completion bash\|zsh\|fish` | Print a shell completion script, for example `source <(openvapt completion bash)` |

Wherever a command takes a report, the `report.json` file or the folder it is in both work. With `--baseline`, what changed is printed and also written into the new report.

The `plan` command, searching with `checks`, help for one command, report folders as arguments, and the comparison written into the report are in v0.2.0 and later. OpenVAPT v0.2.0-alpha.2 and older cannot verify a report that contains a comparison and answer NOT VERIFIED; use v0.2.0 or later.

Scan flags: `--out` (default: a new folder `~/openvapt-reports/<UTC time>/`, mode 0700, in the home folder named by HOME; under sudo that is usually root's, and when sudo keeps your HOME the folder and reports are given back to you), `--open` (opens `report.html` with `/usr/bin/xdg-open` only in a desktop session, never as root), `--format`, `--profile` (`accounts`, `containers`, `network`, `updates` or `web`: one group of checks), `--only`, `--skip`, `--baseline`, `--dry-run`, `--accept-terms`, `--no-sign`, `--quiet`, `--parallel` (1 to 32), `--timeout` (whole scan, for example `30m`), `--fail-on` (`critical`, `high`, `medium`, `low`, `info` or `none`; default `high`), `--suppress` (a suppression file, below).

### Suppressing Accepted Findings

`--suppress <file>` names a JSON list of accepted findings, in the spirit of the Grype and Trivy ignore files but stricter. No file is ever loaded unless you name it. Each entry has `id` (a check id, required), `target` (optional: an exact target or a glob such as `/etc/ssh/sshd_config.d/*`; empty means every target of that check), `advisory` (optional, for `HOST-CVE-001`, `HOST-CVE-002` and `WEB-CVE-001`: one CVE or advisory id; without it the entry also covers advisories published later), `reason` (required, non-empty), `expires` (required, `YYYY-MM-DD`, at most 365 days ahead) and `added_by` (optional). See [docs/suppress.sample.json](docs/suppress.sample.json).

A malformed file, an unknown key, an unknown check id, or an entry without a reason or expiry is refused with exit code 2 before any scanning starts. Expired entries are ignored and listed as a warning. Suppressions are visible, never silent: a suppressed finding keeps its Fail status and severity in every format, appears in a Suppressed Findings section of the HTML and Markdown reports with its reason and expiry, carries a SARIF `suppressions` entry of kind `external` with the reason as justification, and the report header states how many results were suppressed and the file's SHA-256. Suppressed findings do not count toward `--fail-on`; coverage gaps and errors still do. The file is read with the same bounded regular-file reader as reports (1 MiB cap).

Exit codes, for scripts and CI:

| Code | Meaning |
|---|---|
| 0 | Completed; no unsuppressed finding at or above the `--fail-on` severity, and no coverage gap |
| 2 | Invalid arguments or usage, including a rejected `--suppress` or `--baseline` file |
| 3 | Unsuppressed findings at or above the `--fail-on` severity (default: Critical or High) |
| 4 | Incomplete coverage: at least one check could not observe enough to decide |
| 5 | Internal error, a check ended with an error, or the scan was interrupted |
| 6 | The report could not be written |

Checked in order 5, 4, 3: an error or coverage gap is reported before findings, so a clean exit 0 means every selected check reached a verdict. `--fail-on none` never returns 3.

## What It Covers

392 checks in three domains and ten control categories mapped to CIS Controls v8.1 and NIST CSF 2.0: server (patching and lifecycle, accounts and password policy, SSH, sudo, file and key permissions, mount options, kernel hardening, mandatory access control, file capabilities, polkit rules, programs that still run an old file after an update, credential files that other accounts can read, services, systemd service hardening, logging and auditing), network and data services (listening services rated by service identity and how they are bound, firewalls including IPv6, firewall rules compared with what is actually listening, Docker firewall bypass, exposed debugger and application server ports, Redis, MongoDB, PostgreSQL, MySQL, Memcached, Elasticsearch, NFS, Samba, DNS and mail configuration, message brokers, monitoring consoles, SNMP, rsync, VNC and xrdp configuration, self-hosted AI services and MCP servers, admin ports, TLS versions including TLS 1.3 and one post-quantum hybrid key exchange group, ciphers, keys and certificates, also of local mail services through STARTTLS), containers (Docker daemon, privileged containers, socket mounts, kubelet, etcd), known vulnerabilities (offline matching of OS packages and web libraries against OSV and CISA KEV data, with WordPress core inventoried and reported Incomplete because OSV publishes no WordPress feed, each match labelled with its matcher) and web apps (security headers, cookies, CORS, HTTPS, exposed files, logs, debug pages and admin tools, secrets and backups inside web roots on disk, PHP and WordPress hygiene), application stacks (Apache Tomcat Manager, AJP, users and sample apps; Node.js runtime lifecycle, inspector and production mode; Django and Flask debug, host and secret key settings, development servers) and deeper CMS checks (WordPress, Joomla and Drupal configuration permissions, debug output, file editor, automatic updates and version files). Run `openvapt checks` for the full list.

**Known-vulnerability data.** Release builds embed an offline snapshot of OSV advisories for Debian 11 to 13, Ubuntu 20.04 to 26.04 LTS, AlmaLinux and Rocky Linux 8 to 10, Red Hat Enterprise Linux 8 to 10, SUSE Linux Enterprise 12 SP5, 15 SP4, 15 SP5, 15 SP6, 15 SP7, 16.0 and 16.1, SUSE Linux Enterprise Micro 5.4 and 5.5, SUSE Linux Micro 6.0, 6.1 and 6.2, openSUSE Leap 15.6, 16.0 and 16.1, Alpine 3.20 to 3.25, Packagist, npm, PyPI, RubyGems, Go and crates.io, plus the CISA KEV list. Flaws that Ubuntu fixes only through Ubuntu Pro are included. It ages from the day of the release, covers no other distribution, reports a release whose advisories or standard support have ended (such as Debian 11 and Ubuntu 20.04) as Incomplete, and a clean result does not prove that no known vulnerability applies. HOST-CVE-001 lists High and Critical advisories, HOST-CVE-002 known exploited ones, HOST-CVE-004 sums up Medium, Low and unrated advisories per package, and HOST-CVE-005 reads dpkg and apk package lists inside local Docker image layers, labelled heuristic because a later layer may hold a newer version.

## What It Does Not Do

By design: no remote targets (enforced in `internal/scope`), no exploitation, no payloads, no brute force, no changes to the system, no data sent anywhere. It is not a penetration test and absence of findings is not proof of security.

## Repository Layout

```
cmd/openvapt          command-line interface
cmd/sitegen           builds the website from the code
internal/scope        loopback-only network guard (security boundary)
internal/sys          read-only system access; live, dry-run and fake implementations
internal/check        check definition and registry
internal/checks/      host/, network/, web/ checks and shared collectors
internal/engine       runs checks, redacts, builds the report
internal/redact       secret redaction
internal/report       HTML, JSON, SARIF, Markdown, diff
internal/sign         Ed25519 report signing
internal/lab          simulated vulnerable and hardened servers
internal/vulndb       offline vulnerability snapshot and version matching
internal/academy      Academy modules, glossary, course plans and worksheets
scripts/install.sh    one-command installer (verifies the checksum, and the signature when it can; scans nothing unless you pass --run)
site/                 website templates, content and assets
docs/                 architecture, threat model, decision records
```

## Standards

NIST SP 800-115 (methodology, minus the attack phase), CVSS v3.1 (severity), OWASP Top 10:2025, OWASP ASVS 5.0.0 and OWASP WSTG v4.2, CWE, CIS Controls v8.1, NIST CSF 2.0, NIST SP 800-53 Rev. 5, SARIF 2.1.0 (report format). See https://openvapt.com/standards.html.

## Contributing, Security, Citation

- Bugs and ideas: GitHub Issues. Questions: GitHub Discussions. There is no email contact.
- Security flaws in OpenVAPT: GitHub Private Vulnerability Reporting, see [SECURITY.md](SECURITY.md).
- How to contribute: [CONTRIBUTING.md](CONTRIBUTING.md). Governance: [GOVERNANCE.md](GOVERNANCE.md).
- How to cite: [CITATION.cff](CITATION.cff).

## Privacy

OpenVAPT and openvapt.com collect no data. See [PRIVACY.md](PRIVACY.md).

## Licence

OpenVAPT Source-Available Licence 1.3 (`LicenseRef-OpenVAPT-SAL-1.3`, file [LICENSE](LICENSE)): Own Use only, no services, no selling, credit required when you copy, quote, adapt or present OpenVAPT material. Source-available, not OSI open source. See [LICENSING.md](LICENSING.md).

## Citing OpenVAPT

See [Cite OpenVAPT](#cite-openvapt) above. Ready-to-copy APA, IEEE, Harvard, MLA, Chicago, Vancouver, BibTeX, BibLaTeX, RIS and CSL-JSON citations are in [CITING.md](CITING.md), on [openvapt.com/cite.html](https://openvapt.com/cite.html) and from `openvapt cite`.

Names of other projects and products in this repository (for example Lynis, OpenVAS, ZAP, WordPress, Apache Tomcat, Node.js and Django) identify them only. Their owners do not sponsor or endorse OpenVAPT and are not affiliated with it.
