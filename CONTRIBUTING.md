# Contributing to OpenVAPT

Thank you for helping. OpenVAPT is an academic project, so clear explanations matter as much as working code.

## Ground Rules

- Contributors are welcome from anywhere in the world. Write for a worldwide reader: plain English, no assumption of one country's law, currency or customs, and laws named only as examples from several regions.
- AI Cybersecurity Engineers (Claude, OpenAI Codex and any other) must follow [AGENTS.md](AGENTS.md), the AI Cybersecurity Engineer governance policy.
- Detection only. No exploit code, payloads, brute force or intrusive techniques will be accepted.
- This machine only. Never weaken `internal/scope` or the `internal/sys` allow-list.
- Read-only. Checks may only use the `sys.System` interface.
- Cite sources. Every check needs at least one public reference.
- Never paste real secrets, hostnames or full reports into issues or pull requests.

## Adding a Check

1. Create a file in `internal/checks/host`, `network` or `web`, modelled on an existing check.
2. Fill in every field: ID, Title, Severity, CVSS, Summary, Rationale, Detection, Fix, Verify, Refs, Standards. Standards use the current editions: OWASP Top 10:2025 category ids, OWASP ASVS 5.0.0 requirement ids (only where a requirement clearly matches; the test data in `internal/check/testdata` lists the valid ids), CWE and NIST SP 800-53 Rev. 5.
3. Update the simulated lab (`internal/lab/lab.go` and the `internal/lab/fixtures_*.go` files) so the vulnerable lab triggers it and the hardened lab passes it.
4. Teach it: name the check id in the `RelatedChecks` of the Academy module (`internal/academy`) whose text explains the topic, and add a short paragraph there if needed.
5. If the check cites a website that has no publisher entry yet, add one in `internal/sources/sources.go`, then regenerate SOURCES.md with `go test ./internal/sources -update`.
6. Run `make check` (format, vet, tests). The engine tests fail until both labs behave correctly.
7. A new collector, probed path, file class or allow-listed command needs the owner's approval first, and the same change updates EULA.md section 8 and PRIVACY.md section 3 (AGENTS.md 3.11 and 6.2).

## Commits and Pull Requests

- Sign off each commit under the Developer Certificate of Origin: `git commit -s`. See https://developercertificate.org/.
- Use Conventional Commits: `feat(web): add check for ...`, `fix(scope): ...`, `docs: ...`.
- Contributions are licensed under the OpenVAPT Source-Available Licence 1.3, and you grant the licensor a licence to relicense them (LICENSE, section 10). You also authorise the licensor to accept the EULA's protections for contributors on your behalf (LICENSE, section 10(d)). No payment or credit is owed.
- One topic per pull request. CI must be green.

## Reporting Bugs

Use the issue templates: Bug Report, False Positive, False Negative, New Check, Documentation, Factual Error, Teaching Feedback. Security flaws go through GitHub Private Vulnerability Reporting, never a public issue.

## Code of Conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Release Heads

The promotion workflow treats a commit that changes only `CHANGELOG.md`, `CITATION.cff` or files under `release/` as a record commit, not a new release head, so a CHANGELOG-only commit never starts a new release on its own.
