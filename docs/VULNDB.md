# Offline Vulnerability Snapshot

The snapshot committed to the repository is a small, hand-written test fixture (`Fixture: true`). It carries no advisory data, so on a build that embeds it HOST-CVE-001 to HOST-CVE-005 and WEB-CVE-001 report Incomplete with the evidence line "No advisory data: the embedded snapshot is test fixture data", never Pass. `make vulndb` runs cmd/vulndbgen into the embed path (`internal/vulndb/data/snapshot.json.gz`); the release workflow does the same before building. Every report header shows the snapshot date, advisory count and age in days; a snapshot older than 90 days is flagged in the header and by HOST-CVE-003 (Low), never as a failure of the scan.

The simulated labs (`openvapt demo`, engine tests) carry their own illustrative snapshot in memory (`internal/lab/fixtures_vulndb.go`), so the lab behaves the same whichever snapshot the binary embeds.

Ecosystems: Debian 11 to 13, Ubuntu 20.04 to 24.04 LTS, AlmaLinux and Rocky Linux 8 to 10, Red Hat Enterprise Linux 8 to 10, SUSE Linux Enterprise 12 SP5, 15 SP4, 15 SP5, 15 SP6, 15 SP7, 16.0 and 16.1, SUSE Linux Enterprise Micro 5.4 and 5.5, SUSE Linux Micro 6.0, 6.1 and 6.2, openSUSE Leap 15.6, 16.0 and 16.1, Alpine 3.20 to 3.25, Packagist, npm, PyPI, RubyGems, Go and crates.io. OSV publishes no WordPress export (checked against https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt on 2026-10-14), so WordPress core found through `wp-includes/version.php` is inventoried but reported Incomplete by WEB-CVE-001 until a WordPress feed exists; the WordPress version comparator is kept for that day. Every CVE finding names its matcher: "exact version" (the version is listed by the advisory), "range" (OSV range evaluation with the ecosystem's version ordering) or "heuristic" (the version was read from a file header, such as a jQuery banner, rather than a package record). WEB-CVE-001 reports Incomplete for an inventoried ecosystem the snapshot has no advisories for, instead of a silent Pass.

The release pipeline runs cmd/vulndbgen with -out and -ecosystems and keeps every package with a rated advisory, or one listed in KEV. Advisories with no rating at all are left out, so absence of a finding does not mean no CVE applies. The snapshot carries ids and aliases, severity, CVSS score and vector, module streams and affected ranges; summaries, references and dates are dropped to keep it small, and distribution version lists are dropped where ranges cover them. A full build on 2026-12-23 was 116,558 advisories, 10.5 MB compressed and 175 MB uncompressed, and held about 340 MiB of memory once loaded on arm64 macOS. The optional -packages file limits a build to named packages, which can then fail the empty-ecosystem rule by design. A configured ecosystem that yields no advisories fails the build, and withdrawn records are dropped. Runtime scans use only the embedded gzip file and never access the network. The generator reads OSV ecosystem export ZIPs and the CISA KEV JSON feed. 

Sources and licence metadata: OSV ecosystem exports at https://osv-vulnerabilities.storage.googleapis.com/ are aggregated by OSV, and each advisory is licensed by its originating database (GitHub Advisory Database advisories under CC BY 4.0; Debian, Ubuntu, AlmaLinux and Rocky Linux records under their security teams' terms; Red Hat and SUSE records under CC BY 4.0, see below). The CISA KEV catalogue at https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json is a work of the United States Government (public domain in the United States). The snapshot header records these statements and `openvapt version` prints them; THIRD_PARTY_NOTICES.md carries the notice.

Matching tries both the binary name and the source package name, because Debian, Ubuntu and Rocky Linux file advisories under the source name (from the dpkg Source field and rpm SOURCERPM). dpkg packages match by source only, signed kernels (linux-signed*) match as linux at the binary version, and an rpm subpackage matches its source at the source version, with the epoch taken from a sibling package; with no such sibling the source match is skipped, which can miss an advisory. Rocky and AlmaLinux module builds match by module stream, read from the erratum summary and the rpm MODULARITYLABEL; when either is unknown they match only within the same leading version number. Rows are grouped by source package and advisory, so a finding names the source package. Web discovery covers configured document roots, then /srv and /opt, and recognizes composer.lock, package-lock.json versions 1 through 3, poetry.lock, Pipfile.lock, requirements.txt, Gemfile.lock, go.mod, Cargo.lock, wp-includes/version.php, and a best-effort jQuery header. Missing lockfiles or truncated reads make coverage incomplete.

## Red Hat and SUSE

OSV names one ecosystem per Red Hat repository (`Red Hat:enterprise_linux:9::baseos`) and per SUSE product module (`SUSE:Linux Enterprise Module for Basesystem 15 SP6`). A host does not record which of them its packages came from, and the repositories of one release share one version line, so the generator folds them into one release (`Red Hat:enterprise_linux:9`, `SUSE:Linux Enterprise 15 SP6`). A repository name it does not know is folded in, never silently dropped.

| `/etc/os-release` | Snapshot Release |
|---|---|
| `ID=rhel`, `VERSION_ID=9.6`, no `VARIANT_ID` | `Red Hat:enterprise_linux:9` |
| `ID=sles`, `sles_sap` or `sled`, `VERSION_ID=15.6` | `SUSE:Linux Enterprise 15 SP6` |
| `ID=sles`, `VERSION_ID=16.0`, `VARIANT_ID` absent, `server` or `server-sap` | `SUSE:Linux Enterprise 16.0` |
| `ID=sles`, `VERSION_ID=16.0`, `VARIANT_ID=transactional`, `SUSE_SUPPORT_PRODUCT_VERSION=6.2` | `SUSE:Linux Micro 6.2` |
| `ID=sle-micro` or `suse-microos`, `VERSION_ID=5.5` | `SUSE:Linux Enterprise Micro 5.5` |
| `ID=sl-micro`, `VERSION_ID=6.1` | `SUSE:Linux Micro 6.1` |
| `ID=opensuse-leap`, `VERSION_ID=15.6` | `openSUSE:Leap 15.6` |

Anything else is Incomplete with a reason, never Pass: CentOS and CentOS Stream (their packages are numbered separately and no feed covers them), openSUSE Tumbleweed (it changes every day), Red Hat Enterprise Linux CoreOS and other variants, and any release the snapshot does not hold, such as Red Hat Enterprise Linux 7 or a SUSE service pack out of support. `ID_LIKE` is never used.

- **Left out on purpose:** Red Hat extended support streams (EUS, AUS, E4S, TUS), Fast Datapath, OpenShift and every other Red Hat product; SUSE ESPOS, BCL and Teradata streams, High Performance Computing, Enterprise Storage, Installer Updates and technology previews. Their version lines or packages differ. A Red Hat host kept on an older minor release by an extended support subscription can therefore show a finding for a fix it already holds under another version, and each finding says so.
- **Included:** SUSE long term support (LTSS) advisories. Their fix can need a subscription; the weakness exists either way.
- **Package names:** both feeds give binary packages with their own fixed version, so only the binary name is compared. Red Hat module streams come from the erratum summary and the rpm MODULARITYLABEL. The rpm of SUSE releases 12 and 15 does not know that field, so SUSE hosts use the shorter `rpm -qa` query, and each advisory is reported once with every installed package it names. Debug symbol packages are left out.
- **Epochs:** SUSE gives none, so a SUSE version is compared without the epoch when only one side has it.
- **Severity:** a Red Hat erratum without a CVSS vector uses the rating it links to. SUSE publishes no rating in this feed, so a SUSE advisory takes the highest rating that any single-CVE record in the downloaded exports gives one of its CVEs. An advisory nobody rates is kept as `unrated` and counted by HOST-CVE-004.
- **Fixed errata only:** both feeds list errata that have a fix. A weakness without a released fix does not appear.

Licences: Red Hat publishes its security data under CC BY 4.0 and asks for attribution and a link to the original (https://access.redhat.com/security/data). SUSE publishes its security data under CC BY 4.0 (https://www.suse.com/support/security/csaf/, the licence page that https://google.github.io/osv.dev/data/ links for the SUSE feed; the folder https://ftp.suse.com/pub/projects/security/osv/ carries no licence file of its own). Both were read on 2026-12-23. THIRD_PARTY_NOTICES.md carries the credit and says what was changed.

## Severity and KEV Rules in the Generator

- KEV status is set when the record's ID, any alias or any `upstream` identifier is in the CISA KEV feed. Debian records (DEBIAN-CVE-*) name their CVE only in `upstream`, and Ubuntu records (UBUNTU-CVE-*) only inside their own identifier.
- For each of these CVEs the snapshot keeps the date the entry was added, its due date and whether CISA knows of ransomware use. HOST-CVE-002 and WEB-CVE-001 show them. The due date applies to US federal agencies. A snapshot without these fields still loads.
- Severity uses the first valid CVSS v3 vector. Without one, a CVSS v4.0 vector is rated conservatively without the official macrovector table, rounding up so nothing is under-rated: critical when the attack is network, low complexity, no attack requirements, no privileges, no user interaction and the vulnerable system impact is High; high when any vulnerable or subsequent system impact is High; otherwise medium. An unparsable v4 vector is rated high so it is kept. Only CVSS v3 fills the score and vector fields.
- Without any CVSS vector, an Ubuntu priority of critical or high is used as the severity; medium and low keep their word, and negligible counts as low.
- AlmaLinux records have no severity field, so a summary opening "Critical:" or "Important:" rates them critical or high, and "Moderate:" or "Low:" medium or low.

## Generator Limits

Downloads are HTTPS only, including redirects, streamed to temporary files with a 4 GiB cap per file (checked against Content-Length first, then while copying), with a 15 minute timeout. Exports are processed one at a time and only one is kept on disk. A record over 64 MiB, more than 2,000,000 records or more than 40 GiB of uncompressed records in one export is an error (the Ubuntu export was about 1 GB compressed and 10 GB uncompressed on 2026-12-23). Parse failures are counted and reported per ecosystem, and more than 1% fails the build.

## Stopped Feeds

OSV also serves exports for single releases, such as `Debian:12/all.zip` and `Ubuntu:24.04:LTS/all.zip`, but has not updated them since October 2024. The generator reads only the export named after the ecosystem (`Debian/all.zip`), which holds the records of every release, and filters the records by release. It stops the build when the newest record of an export changed more than 30 days ago, or carries no date.

Until 2026-12-23 the generator preferred the exports of single releases. Every published build up to v0.2.0 therefore holds almost no advisories from after October 2024 for Debian 11 to 13, Ubuntu 20.04 to 24.04 LTS and Alpine 3.20, and no Ubuntu advisory in it is marked as known exploited.
