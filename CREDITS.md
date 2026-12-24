# Credits, Sources and Citations

OpenVAPT is transparent and open about where every line of code comes from, because it exists for own use and academic purposes: a reader should be able to trace any file back to its author, its exact upstream source and its licence. This file lists everything OpenVAPT uses, includes, refers to, applies, integrates or was built with, so that every source is cited accurately and honestly. If you find something missing or wrong, please open an issue.

**Forked code:** none. OpenVAPT does not fork or copy any other project's source code. The only third-party texts included word for word are licence texts (listed below), and the only third-party code shipped is the Go standard library and runtime in the program and the self-hosted website libraries listed below.

## 1. Authorship

All code, tests, documentation, website content, course material and legal drafts were researched, developed and built by AI Cybersecurity Engineers under the direction of the project owner. See [AI-DISCLOSURE.md](AI-DISCLOSURE.md) for the exact systems, models, versions and roles:

- **Claude Opus 5.5** (Anthropic), through **Claude Code**: the original design and most of the code, website, course and legal drafts of the first builds.
- **GPT-5.6** (OpenAI, `gpt-5.6-sol`), through **Codex CLI 0.162.1**: independent code review, fixes, network and data-service checks, report redesign.
- **GPT-6** (OpenAI, `gpt-6-sol`), through **Codex CLI 0.162.1 and 0.172.0**: offline vulnerability matching engine; four independent reviews of the 2026-12-23 round.
- **Claude Fable 5.1** (Anthropic), through **Claude Code**: the 2026-10-14 review and build round.
- **Claude Fable 5.2** (Anthropic), through **Claude Code**: the 2026-12-09 review and build round (41 new checks, check and engine fixes, 12 Academy modules, current standards editions), with separate fresh-context review runs by the same model.
- **Claude Opus 5.6** (Anthropic), through **Claude Code**: the 2026-12-23 usability round (`plan` command, check search, command help, report comparison) and the change to Stable-only releases; for v0.3.0, new checks, vulnerability data for more Linux distributions, report formats and commands and the website redesign; with separate fresh-context review runs by the same model.

## 2. Included in the Compiled Program

| Component | Version | Licence | Source |
|---|---|---|---|
| Go standard library and runtime | Built with Go 1.26.12 in CI and releases (pinned by the `toolchain` line in `go.mod`; Go 1.27.1 used for local development); minimum Go version 1.26.0 (`go.mod`) | BSD 3-Clause | https://go.dev/ , licence text in THIRD_PARTY_NOTICES.md |

No third-party Go modules are used (`go.mod` has no `require` entries).

## 3. Included in the Website (Self-Hosted, Unmodified)

| Component | Version | Licence | Source | Used For |
|---|---|---|---|---|
| AG Grid Community | 37.0.0 | MIT | https://www.ag-grid.com/ , https://github.com/ag-grid/ag-grid | Check catalogue data grid |
| Apache ECharts | 6.1.0 | Apache-2.0 | https://echarts.apache.org/ | Charts |
| React and React DOM | 19.3.1 | MIT | https://react.dev/ , https://github.com/facebook/react | The interactive check chart on the home page |
| Lucide (lucide-static) | 1.89.0 | ISC | https://lucide.dev/ | Icons, inlined as SVG at build time |
| IBM Plex Sans | 2.0.0 (npm @ibm/plex-sans) | SIL Open Font License 1.1 | https://github.com/IBM/plex | Body and heading typeface |
| IBM Plex Mono | 2.5.0 (npm @ibm/plex-mono) | SIL Open Font License 1.1 | https://github.com/IBM/plex | Code typeface |

Exact versions are also recorded in `site/static/assets/vendor/VERSIONS.txt`, and each licence is published in `site/static/assets/vendor/LICENSES/`.

### 3a. File-by-File Inventory of Third-Party Code

Every third-party file served by the website, the exact upstream file it was copied from (by `site/scripts/vendor.mjs`, byte for byte, unmodified, except the AG Grid icon font, which is decoded from a data URL), its copyright holder, licence, and SHA-256. A test (`internal/sources/vendor_test.go`) fails the build if any served third-party file's hash, licence text or version stops matching this table.

| Published File | Upstream Source (npm Package Path) | Copyright | Licence | SHA-256 |
|---|---|---|---|---|
| `assets/vendor/ag-grid-community.min.js` | `ag-grid-community@37.0.0/dist/ag-grid-community.min.noStyle.js` | (c) 2015-2026 AG GRID LTD | MIT | `9fce18e344e51187005dae2cd215e247b880f482f7c56ae3f6f13b62e7165272` |
| `assets/vendor/ag-grid.min.css` | `ag-grid-community@37.0.0/styles/ag-grid.min.css` | (c) 2015-2026 AG GRID LTD | MIT | `4078c2f5f2e704608b12da5f87c994dd3cd91bb9294ca0c177ee191bdbf7eb3f` |
| `assets/vendor/ag-theme-quartz.min.css` | `ag-grid-community@37.0.0/styles/ag-theme-quartz-no-font.min.css` | (c) 2015-2026 AG GRID LTD | MIT | `e9034af4a0931f8f4840fdc2d393012f47cb523aa25f72fa3e5a0d0eec280922` |
| `assets/vendor/ag-grid-quartz.woff2` | the icon font held as a data URL in `ag-grid-community@37.0.0/styles/agGridQuartzFont.css`, decoded to a file by `site/scripts/vendor.mjs` | (c) 2015-2026 AG GRID LTD | MIT | `d119c413b2b543cab01e32e416b9d0c87ff1b31854f8b3331236bbcbe2d77c94` |
| `assets/vendor/echarts.min.js` | `echarts@6.1.0/dist/echarts.min.js` | (c) 2017-2026 The Apache Software Foundation; bundles ZRender 6.1.0 ((c) 2017 Baidu Inc.) and code derived from d3.js ((c) 2010-2016 Mike Bostock) | Apache-2.0; ZRender BSD 3-Clause; d3 parts BSD 3-Clause | `b66b25aeb4df84e33199dc21694014d336d222cbd9deb0e5a7c14bd6aa0d0fd0` |
| `assets/fonts/IBMPlexSans-{Regular,Medium,SemiBold,Bold}.woff2` | `@ibm/plex-sans@2.0.0/fonts/complete/woff2/` | (c) 2017 IBM Corp., Reserved Font Name "Plex" | SIL OFL 1.1 | Regular `78efbe80177406a1b80d5925e706e3366290bf0d5309d7b0bd2d7f0d607f3c4c`; Medium `0497fab52b9c10f9efbec00be509b16d449a1e277098f03af929ef1e7cbddb54`; SemiBold `0fe2655c3c88b0b4c578b0046333fde7fb60d18419b9d07b4a1e115ac893e7f6`; Bold `0ee7512b5d3b040fe7c0b874df0965b357777d3929f627dfea202ff63834d05d` |
| `assets/fonts/IBMPlexMono-{Regular,Medium}.woff2` | `@ibm/plex-mono@2.5.0/fonts/complete/woff2/` | (c) 2017 IBM Corp., Reserved Font Name "Plex" | SIL OFL 1.1 | Regular `ba204497f16b6d334cee9d1e963a831b73e3a56e1d6300a8489d18df7214b350`; Medium `33faf307fa6031fb4062276d7320a6d632de890cbb347576fd80cfa01077bc25` |
| Inline SVG icons (48): badge-x, building-2, gavel, headset, house, lock-keyhole, shield-off, umbrella-off, user-check, shield-check, calendar, code-xml, book-open, download, git-pull-request, list-checks, scale, server, network, globe, search, wrench, circle-check, triangle-alert, info, external-link, file-text, lock, eye-off, ban, graduation-cap, chevron-right, flask-conical, quote, gauge, book-marked, bot, check, chevron-down, copy, database, file-down, menu, mouse-pointer-2, pause, play, rotate-ccw, rss | `lucide-static@1.89.0/icons/<name>.svg`, copied to `site/icons/` and inlined into pages at build time | (c) 2026 Lucide Icons and Contributors; calendar, check, chevron-down, chevron-right, database, download, external-link, info, lock, rss, search and server are derived from Feather, (c) 2013-present Cole Bemis | ISC; Feather-derived icons also MIT | per icon, see `site/icons/` |
| `assets/field.js` (generated) | Bundled by esbuild 0.28.2 from `site/src/field.tsx`; contains `react@19.3.1`, `react-dom@19.3.1` and `scheduler@0.28.0` in their production builds | (c) Meta Platforms, Inc. and affiliates; `site/src/field.tsx` is OpenVAPT's | MIT (React parts); OpenVAPT Licence (own code) | changes with every build; not pinned |
| `assets/site.css` (generated) | Generated by Tailwind CSS 4.3.5 from `site/styles/site.css`; embeds Tailwind's preflight base styles (`tailwindcss@4.3.5/preflight.css`, which itself credits CSS Remedy and modern-normalize) | Utility output and preflight (c) Tailwind Labs, Inc.; the project's own styles are OpenVAPT's | MIT (Tailwind parts); OpenVAPT Licence (own styles) | changes with every build; not pinned |

Published licence texts: `assets/vendor/LICENSES/ag-grid-community.txt`, `echarts.txt`, `echarts-NOTICE.txt`, `zrender.txt`, `d3.txt`, `react.txt`, `lucide.txt` (includes Feather's MIT notice), `ibm-plex.txt`, `tailwindcss.txt`.

Everything else in the repository (all Go code under `cmd/` and `internal/`, templates under `site/templates/`, the website's own CSS and JavaScript, tests, fixtures, scripts and documents) is original OpenVAPT work as described in section 1; no snippet was copied from Stack Overflow, blogs or other projects. Where a check's logic follows a published standard, that standard is cited on the check's own page next to a GitHub permalink to the exact source lines.

## 4. Build and Development Tools (Not Shipped)

| Tool | Version | Licence | Used For |
|---|---|---|---|
| Tailwind CSS and @tailwindcss/cli | 4.3.5 | MIT | Generating the website stylesheet (its preflight base styles end up in `site.css`; see 3a) |
| Node.js | 24.x | MIT | Running the website asset build |
| staticcheck | 2025.1.1 | MIT | Static analysis in CI |
| gosec | v2.22.0 | Apache-2.0 | Security static analysis in CI |
| govulncheck | v1.1.4 | BSD 3-Clause | Known-vulnerability scanning in CI |
| ShellCheck | as installed on the GitHub runner | GPL-3.0 | Checking the shell scripts in CI |
| cosign, installed by sigstore/cosign-installer v4.1.2 (pinned to commit 6f9f177) | v3.0.6 | Apache-2.0 | Keyless signing of release binaries |
| cyclonedx-gomod | v1.8.0 | Apache-2.0 | Software bill of materials for releases |
| GitHub Actions: actions/checkout v7.0.1 (commit 3d3c42e), actions/setup-go v7.0.0 (b7ad1da), actions/setup-node v7.1.0 (949feb2), actions/upload-artifact v7.0.2 (cf430e0), actions/download-artifact v8.0.2 (9000827), actions/attest-build-provenance v4.2.2 (4d10147), github/codeql-action v4.38.3 (24c5418) | pinned by full commit SHA in `.github/workflows/` | MIT | CI and release automation |
| Git, GitHub, GitHub CLI | current | various | Version control, hosting, repository settings |

## 5. Licence and Legal Texts Used

| Text | How Used | Source |
|---|---|---|
| OpenVAPT Source-Available Licence 1.3 (1.0 before the Teaching terms, 1.1 before the Credit condition, 1.2 before the Disclaimer travelled with shared copies) | Original text drafted by an AI Cybersecurity Engineer in `LICENSE`; replaced the PolyForm Noncommercial License 1.0.0 before any release, and no PolyForm text is retained | `LICENSE` |
| Go BSD 3-Clause licence | Included word for word in THIRD_PARTY_NOTICES.md | https://go.dev/LICENSE |
| Contributor Covenant 2.1 | Adopted by reference (linked, not copied) | https://www.contributor-covenant.org/version/2/1/code_of_conduct/ |
| Developer Certificate of Origin 1.1 | Referenced for commit sign-off | https://developercertificate.org/ |
| Legislation named in the legal documents and the Academy | Referred to by name only as examples; no text copied | United States: Computer Fraud and Abuse Act, California Consumer Privacy Act, Export Administration Regulations. United Kingdom: Computer Misuse Act 1990, UK GDPR. European Union: Directive 2013/40/EU, General Data Protection Regulation, Regulation (EU) 2021/821. Council of Europe: Convention on Cybercrime. Malaysia (the owner's country, whose law governs the Agreement): Computer Crimes Act 1997, Cyber Security Act 2024, Personal Data Protection Act 2010, Contracts Act 1950, Consumer Protection Act 1999, Strategic Trade Act 2010, Copyright Act 1987, Communications and Multimedia Act 1998. |

The licence, EULA, Disclaimer, Privacy Policy and Acceptable Use Policy are original drafts written by AI Cybersecurity Engineers. They were not copied from any template.

## 6. Standards and Methodologies Applied

| Standard | Applied To |
|---|---|
| NIST SP 800-115, Technical Guide to Information Security Testing and Assessment | Scan phases (Planning, Discovery and Reporting of its four phases; the Attack phase is omitted) and report structure |
| FIRST CVSS v3.1 Specification | Severity scale and representative base vectors for every check |
| OWASP Top 10:2025 | Check mapping |
| OWASP Application Security Verification Standard (ASVS) 5.0.0 | Check mapping for web checks that have a clear requirement; the others carry no ASVS id |
| OWASP Web Security Testing Guide (WSTG) v4.2 | Check mapping |
| CIS Critical Security Controls v8.1 (Center for Internet Security, CC BY-NC-ND 4.0) | Each of the 10 control categories (and so every check, through its category) is mapped to CIS Control numbers, at control level, and each check carries CIS Safeguard ids; ids and OpenVAPT's own paraphrased labels only, no CIS text is reproduced (`internal/check/category.go`) |
| NIST Cybersecurity Framework (CSF) 2.0 | Each control category is mapped to CSF 2.0 Category identifiers such as PR.AA (`internal/check/category.go`) |
| MITRE ATT&CK | Technique pages cited as references on persistence, privilege and credential checks (see SOURCES.md) |
| MITRE Common Weakness Enumeration (CWE) | Check mapping and links |
| NIST SP 800-53 Rev. 5 | Control mapping |
| OASIS SARIF 2.1.0 | SARIF report format |
| Schema.org vocabulary | Website structured data (JSON-LD) |
| Sitemaps protocol 0.9, llms.txt convention | Website discovery files |
| Semantic Versioning 2.0.0, Conventional Commits 1.0.0 | Versioning and commit messages |
| CIS Benchmarks | Topics named only; no CIS text copied |

## 7. Sources Cited by Checks and the Academy

The complete list is in [SOURCES.md](SOURCES.md). It is generated from the code by `internal/sources`, so it always names every reference that every check and Academy module cites, grouped by publisher, with which checks cite it. A test fails the build if SOURCES.md is stale, or if a check cites a website whose publisher, terms and credit line are not recorded.

### 7b. Credit Lines Required by Publishers

OpenVAPT cites these sources by title, identifier and link and does not copy their text. Some publishers ask for, and for others it is good practice to give, the following acknowledgements. Use of a source does not imply that its publisher endorses OpenVAPT.

- **The MITRE Corporation:** © The MITRE Corporation. ATT&CK®, CVE® and CWE™ are trademarks of The MITRE Corporation. ATT&CK technique identifiers, CWE identifiers and CVE identifiers are used under MITRE's published terms of use.
- **FIRST:** CVSS is owned by FIRST.Org, Inc. (Forum of Incident Response and Security Teams) and is used under the terms FIRST publishes for public use of CVSS, with attribution and a link to https://www.first.org/cvss/. FIRST does not endorse OpenVAPT. OpenVAPT applies the CVSS v3.1 scale and vectors as representative scores; they are not official scores.
- **Center for Internet Security:** CIS Controls® v8.1 is © Center for Internet Security, Inc. and published under CC BY-NC-ND 4.0. OpenVAPT refers to CIS Control and Safeguard numbers only and reproduces no CIS text; CIS Benchmarks are named as topics only.
- **OWASP Foundation:** OWASP Top 10, ASVS, WSTG and the Cheat Sheet Series are © OWASP Foundation and published under CC BY-SA 4.0.
- **NIST:** NIST publications and CSF 2.0 are works of the U.S. Government, not subject to copyright in the United States; the NVD may include third-party content. Use does not imply endorsement by NIST.
- **IETF:** RFCs are © IETF Trust and the persons identified as the document authors.

## 7a. Vulnerability Data

| Source | Used For | Licence |
|---|---|---|
| OSV (osv.dev) ecosystem exports | Advisories for Debian, Ubuntu, AlmaLinux, Rocky Linux, Red Hat Enterprise Linux, SUSE Linux Enterprise, openSUSE Leap, Alpine, Packagist, npm, PyPI, RubyGems, Go and crates.io, downloaded by `cmd/vulndbgen` in the release pipeline or when you run `make vulndb`, never during a scan | Not under the OpenVAPT licence: each advisory is licensed by its publisher (CC BY-SA 4.0 for Ubuntu and Alpine, others as listed in THIRD_PARTY_NOTICES.md), and the combined snapshot is offered under CC BY-SA 4.0. Recorded in the snapshot header and THIRD_PARTY_NOTICES.md (see docs/VULNDB.md) |
| Red Hat security data, by Red Hat, Inc. (https://security.access.redhat.com/data/osv/), through OSV | Errata for Red Hat Enterprise Linux 8 to 10, reduced to identifiers, ratings, package names and fixed versions | CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/); terms at https://access.redhat.com/security/data. Red Hat does not endorse OpenVAPT |
| SUSE security data, by SUSE LLC (https://ftp.suse.com/pub/projects/security/osv/), through OSV | Advisories for SUSE Linux Enterprise, SUSE Linux Micro and openSUSE Leap, reduced to identifiers, package names and fixed versions, with a severity added from other publishers | CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/); terms at https://www.suse.com/support/security/csaf/. SUSE does not endorse OpenVAPT |
| CISA Known Exploited Vulnerabilities catalogue | Marking advisories that are known to be exploited, with the date added, due date and ransomware flag | CC0 1.0 (https://www.cisa.gov/sites/default/files/licenses/kev/license.txt); recorded in the snapshot header |

The repository currently ships a small, hand-written **test fixture** snapshot whose versions are illustrative, not authoritative.

## 8. Data Sources for Version Tables

| Table | Location | Sources (Dated 2026-10-13; Operating System Table Updated 2026-12-09) |
|---|---|---|
| Operating system end-of-life dates | `internal/checks/host/os_patch.go` | Ubuntu release cycle, Debian releases and LTS, Red Hat Enterprise Linux life cycle, Fedora and Alpine release pages, SUSE Linux Enterprise and openSUSE lifecycle pages, endoflife.date (community data) |
| PHP end of security support | `internal/checks/web/php.go` | https://www.php.net/supported-versions.php |
| Well-known service ports | `internal/checks/network/listeners.go` | IANA Service Name and Transport Protocol Port Number Registry |

These tables can contain errors and become outdated; Codex's review found one (Debian LTS dates), which Codex corrected on 2026-10-13.

## 9. Design References

The website and report design follow, without copying code, the public design guidance of:

- **Ant Design 5** (Ant Group, MIT): colour tokens, component shapes and states. https://ant.design/
- **IBM Carbon Design System** (IBM, Apache-2.0): grid, typography and data density. https://carbondesignsystem.com/
- Apple's published interface guidance on response and motion, as summarised in the "apple-design" agent skill by Emil Kowalski (https://github.com/emilkowalski/skills), and the "taste-skill" anti-template design guidance; both were used as AI instructions, not shipped.

## 10. Infrastructure (Not Part of the Software)

- Website hosting: a virtual private server from The Constant Company, LLC (Vultr).
- HTTPS certificate: Let's Encrypt.
- Source hosting, issues and CI: GitHub, Inc.
