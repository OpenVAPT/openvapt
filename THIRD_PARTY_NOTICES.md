# Third-Party Notices

OpenVAPT has no third-party Go module dependencies (see `go.mod`). The compiled program statically includes the Go standard library and runtime and, in release builds, an embedded snapshot of public vulnerability advisory data (see "Vulnerability Advisory Data" below).

## Go Standard Library

Copyright 2009 The Go Authors. Licensed under the BSD 3-Clause License:

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
- Neither the name of Google LLC nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Vulnerability Advisory Data (release builds only)

Release binaries embed a snapshot built by `cmd/vulndbgen` from: OSV ecosystem exports (osv.dev), which aggregate the Debian Security Tracker, Ubuntu Security Notices, AlmaLinux and Rocky Linux errata, Red Hat and SUSE security data, the Alpine security database and the GitHub Advisory Database (npm and Packagist advisories, CC BY 4.0, (c) GitHub, Inc. and contributors); and the CISA Known Exploited Vulnerabilities catalogue (a work of the United States Government). Advisory identifiers and aliases, severity, CVSS score and vector, affected ranges, and for known exploited vulnerabilities the catalogue dates and ransomware flag are included; summaries, references and full texts are not. Each publisher's own terms apply to its data. The snapshot header records the sources, their web addresses and licence statements, and `openvapt version` prints them. The snapshot in the source repository is a small hand-written test fixture.

Two publishers ask for credit under the Creative Commons Attribution 4.0 International licence (CC BY 4.0, https://creativecommons.org/licenses/by/4.0/), which provides the material as is and without warranties:

- **Red Hat security data**, by Red Hat, Inc. Original: https://security.access.redhat.com/data/osv/ (terms: https://access.redhat.com/security/data). Changes made: only errata for Red Hat Enterprise Linux 8 to 10 are kept, repositories are merged into one release, and each erratum is reduced to its identifiers, rating, module streams, package names and fixed versions.
- **SUSE security data**, by SUSE LLC. Original: https://ftp.suse.com/pub/projects/security/osv/ (terms: https://www.suse.com/support/security/csaf/). Changes made: only the SUSE Linux Enterprise, SUSE Linux Micro and openSUSE Leap releases listed in docs/VULNDB.md are kept, product modules are merged into one release, each advisory is reduced to its identifiers, package names and fixed versions, and a severity taken from other publishers' ratings of the same CVE is added. That severity is not a SUSE rating.

Red Hat and SUSE do not endorse OpenVAPT.

## Referenced, Not Included

Check descriptions cite public documents (OWASP, NIST, FIRST, MITRE, RFCs, vendor manuals). Their text is not copied into OpenVAPT beyond short titles. CIS Benchmark topics are named only; no CIS text is included.

## Website Only (not part of the openvapt program)

The openvapt.com website self-hosts these files, vendored by `site/scripts/vendor.mjs`. Their licence texts are published at `assets/vendor/LICENSES/` and versions in `assets/vendor/VERSIONS.txt`.

| Package | Used For | Licence |
|---|---|---|
| AG Grid Community | Check catalogue data grid | MIT |
| Apache ECharts | Charts | Apache-2.0 (see its NOTICE) |
| ZRender 6.1.0, bundled inside echarts.min.js | ECharts rendering engine | BSD 3-Clause, (c) 2017 Baidu Inc. |
| d3.js-derived code, bundled inside echarts.min.js | Treemap, tree and force layouts and number utilities | BSD 3-Clause, (c) 2010-2016 Mike Bostock |
| React, React DOM and Scheduler, bundled inside field.js | The interactive check chart on the home page | MIT, (c) Meta Platforms, Inc. and affiliates |
| Lucide (lucide-static) | Icons, inlined as SVG at build time | ISC; icons derived from Feather are also MIT, (c) 2013-present Cole Bemis |
| IBM Plex Sans and IBM Plex Mono | Typography | SIL Open Font License 1.1 |
| esbuild and TypeScript | Build-time bundling and type checking of the home page chart; not shipped | MIT; Apache-2.0 |
| Tailwind CSS | Build-time CSS generation; its preflight base styles are embedded in the generated site.css | MIT, (c) Tailwind Labs, Inc. |

The design follows the public design guidance of Ant Design (MIT) and IBM Carbon (Apache-2.0); no code from those libraries is shipped.
The IBM Plex npm packages contain an install-time telemetry configuration; the build installs with `--ignore-scripts`, so it never runs, and only the font files are copied.

A file-by-file inventory with exact upstream paths, copyright holders and SHA-256 hashes is in CREDITS.md section 3a.
