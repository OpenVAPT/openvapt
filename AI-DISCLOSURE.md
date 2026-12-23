# AI Disclosure

**OpenVAPT is researched, developed and built entirely by AI Cybersecurity Engineers under human direction.** This file states, as precisely and honestly as we can, who and what produced it.

## What "AI Cybersecurity Engineer" Means

AI Cybersecurity Engineers are AI systems (Claude by Anthropic, through Claude Code, and OpenAI Codex) acting in a cyber security engineering role. They are not people, not registered or professional engineers, and provide no professional engineering or security service. The name describes the role the AI systems play in this project. It is not a job title, qualification, licence or registration, and no human engineer, registered engineer or professional service was involved in building OpenVAPT.

## Summary

| Question | Answer |
|---|---|
| Who wrote the code? | AI systems. No human hand-wrote the code. |
| Who wrote the documentation, website, course and legal drafts? | AI systems. |
| What did the human owner do? | Set the goals and rules, made every product and policy decision, answered the AI's questions, approved what was built, published and deployed, and owns and runs the project. |
| Has a human security expert audited the code? | No. |
| Has a human lawyer drafted or reviewed the legal documents? | No. The legal documents were drafted by an AI Cybersecurity Engineer and reviewed by a separate AI system acting as the project's legal reviewer (an AI lawyer). No human lawyer drafted or reviewed them, and they are not lawyer-approved. If you need legal advice, get your own. |
| How can I see which commits were made by AI Cybersecurity Engineers? | All of them are. Each commit made by an AI system carries a `Co-Authored-By` line naming it. Release promotion commits are made by the GitHub Actions bot from `cmd/channel` and carry no model trailer. |

## AI Systems Used

| System | Provider | Interface and Version | Role |
|---|---|---|---|
| Claude Opus 5.5 (model id `claude-opus-5-5`) | Anthropic | Claude Code (desktop app), October 2026 | Planned, designed and architected the system; wrote and tested most of the code (Codex wrote the parts listed in its row); wrote the website, course (Academy), documentation and legal drafts; built, committed, pushed and deployed; coordinated the other AI systems; verified their output. On 2026-10-13 it also ran independent AI audits (separate review runs, not human audits) of the release pipeline, the scanner, the checks and the website and fixed what they found; generated the source inventory SOURCES.md (from `internal/sources`); and drafted the Governance, Control and Assurance Framework adopted by the owner. On 2026-10-14, on the owner's instruction that OpenVAPT is for the whole world, it revised the licence, legal documents, Academy, website, FAQ, structured data, team rules (AGENTS.md 1.5, CLAUDE.md, GOVERNANCE.md, CONTRIBUTING.md) and GitHub profile for a worldwide audience; separate fresh-context AI legal reviewer runs reviewed that wording. |
| Claude (same model, as a separate AI system) | Anthropic | Claude Code sub-agent | Acts as the project's legal reviewer (an AI lawyer covering technology law in Malaysia, where the owner is, the laws of the main regions where OpenVAPT is used, and source-available licensing): reviewed, audited and rewrote the legal documents; produced findings and replacement clauses that were then applied. This is an AI review, not legal advice. |
| GPT-5.6 (model id `gpt-5.6-sol`) | OpenAI | Codex CLI 0.162.1 | Performed an independent read-only code review (17 findings, 15 improvement proposals) and implemented the fixes; later built 18 network, data-service and TLS checks and the professional report redesign to Claude's specification. Each piece of work was done on a separate branch and reviewed by Claude before merging. |
| GPT-6 (model id `gpt-6-sol`) | OpenAI | Codex CLI 0.162.1 and 0.172.0 | Built the offline vulnerability matching engine (version comparison, inventory, matching, generator, four checks) to Claude's specification, on a separate branch. Claude reviewed it and corrected a factual error in the test data before merging. On 2026-12-23 it made four independent, read-only reviews of the changes since v0.2.0-alpha.2 by reading the code, without running it. They reported 7, 16, 11 and 8 findings; each was fixed or, in a few cases, stated as a limit. |
| Claude Fable 5.1 (model id `claude-fable-5-1`) | Anthropic | Claude Code (desktop app) and sub-agents, October 2026 | Led the 2026-10-14 full review and build round under the owner's direction. Review: six separate read-only audit runs (scanner and checks, website, GitHub pipeline, legal documents, team governance and Academy, comparable products) and a synthesis with a prioritised roadmap, which the owner approved. Build: eight work streams in separate branches that added 142 checks (165 to 307) and 10 Academy modules, fixed the false positives and honesty gaps the audit found, hardened the release pipeline (reproducible double build, signed checksums, DCO and CodeQL), polished the website and applied the owner-approved legal bundle (EULA 2.4, Licence 1.3, acknowledgements 1.7, AGENTS.md 1.4, GCA 1.1, Disclaimer 1.7, Privacy 1.6). Verification: four fresh-context verifier runs (software with staticcheck and gosec, pipeline, legal second review under AGENTS.md 6.2, website in a browser at phone and desktop widths) whose findings were fixed before the branch was offered for merge. Reports are in the owner's planning folder (docs/audit/review-2026-10-14) and the public record is this repository's history and CHANGELOG.md. All of this is a same-model-family review (Claude reviewing Claude); it is an AI review, not a human audit or legal advice. |
| Claude Fable 5.2 (model id `claude-fable-5-2`) | Anthropic | Claude Code and sub-agents, December 2026 | Led the 2026-12-09 review and build round under the owner's direction, acting as AI Cybersecurity Engineers. Review: separate read-only audit runs of the checks, the engine and core packages, the installer, the release pipeline, the website, the VAPT skill and the Academy. Build: 41 new checks (316 to 357), corrections to the logic of many existing checks (false positives on stock distribution configurations, firewall and web server configuration parsing, the Content-Security-Policy and cookie rules), engine and core fixes (redaction, report writing, the 64 character key fingerprint, the installer's signature rule for `--run`), the move to OWASP Top 10:2025, ASVS 5.0.0 and CIS Controls v8.1 naming, 12 new Academy modules and 60 new glossary terms, and the Go toolchain update. Verification: independent fresh-context review runs by the same model, which read the changed files without the author's reasoning; their findings were fixed before the branch was offered. This is a same-model review (Claude reviewing Claude). It is an AI review, not a human audit or legal advice, and CHANGELOG.md lists what was not verified on real systems. |
| Claude Opus 5.6 (model id `claude-opus-5-6`) | Anthropic | Claude Code (desktop app) and sub-agents, December 2026 | Led the 2026-12-23 usability round under the owner's direction, acting as AI Cybersecurity Engineers: the `plan` command, searchable checks, command help, a corrected comparison of two reports, the changes and filters in the HTML report, the WebMCP tools and matching website text; and the change to Stable-only releases, with the matching policy and legal wording drafted and reviewed by separate AI legal reviewer runs. Verification: the first review runs were by the same model, in fresh contexts that read the changed files without the author's reasoning. OpenAI Codex (`gpt-6-sol`) then reviewed the changes since the last release four times, and its findings were fixed or stated as limits (see its row). The fixes for its last review were checked by two separate fresh-context runs of Claude before the merge, a same-family review; a Stable release waits for a further Codex review of them. It is an AI review, not a human audit or legal advice. |

The OpenAI Codex CLI is also configured on the owner's computer for image generation, but no AI-made images are used in OpenVAPT. The logo (`site/static/assets/icon.svg`) is a small SVG written by Claude.

## What This Means for You

- Code and text built by AI Cybersecurity Engineers can contain mistakes, including security mistakes, false statements and legal errors. Treat everything in OpenVAPT as unverified until you have checked it yourself.
- The code is public so that anyone can review it. Independent human review is very welcome (see SECURITY.md and CONTRIBUTING.md).
- Copyright may not exist in some parts built by AI Cybersecurity Engineers under the laws of some countries. The licence applies to the extent rights exist; the EULA's promises apply to the whole Software.
- You use OpenVAPT 100% at your own risk, as stated in the EULA and Disclaimer.

## How the Work Was Checked

- Every check is tested against a simulated vulnerable server (it must fail) and a simulated hardened server (it must pass).
- Continuous integration runs formatting, `go vet`, unit and lab tests with the race detector, staticcheck, gosec, govulncheck, Linux builds, the website build, and checks that the website collects no data and publishes no email address.
- Every factual statement about the server (logging off, DNS query logging off, hosting provider, certificate issuer) was checked on the live server by Claude on 2026-10-13 before being written into the Privacy Policy.
- On 2026-10-14 the whole project (software, website, repository and pipeline, legal documents, governance) was audited again by six separate AI review runs, rebuilt in eight streams, then verified by four fresh AI review runs before merge (Claude Fable 5.1; see the table above). Verifier findings were fixed, not waived.
- On 2026-12-09 the checks, engine, installer, pipeline, website, VAPT skill and Academy were reviewed and extended again, then checked by separate fresh-context AI review runs before the branch was offered (Claude Fable 5.2; see the table above). Reviewer findings were fixed, not waived.
- On 2026-12-23 the command line, report and website changes of the usability round were checked by separate fresh-context AI review runs (Claude Opus 5.6) and, together with the Stable-only release change, by four independent reviews by OpenAI Codex (`gpt-6-sol`; see the table above). The new reading of web server configurations is tested on simulated configurations; its rules for choosing an Apache virtual host were also compared with a real Apache 2.4 server, those for nginx were not compared with a real server.
- These checks reduce, but do not remove, the risk of mistakes.

## How OpenVAPT Is Governed, Controlled and Assured

OpenVAPT follows a written framework, GOVERNANCE-CONTROL-ASSURANCE.md in the source repository, which is part of the rules in AGENTS.md. In plain English:

- **Governance (who decides).** One human owner makes every product and policy decision and approves every sensitive change in chat. Everyone else in the process is an AI system. A separate AI system acting as the legal reviewer decides what may be said in public and in the legal documents.
- **Control (what is allowed).** Changes are sorted into risk tiers. Higher tiers need more checks before they are merged or released. Some controls are built into the code and the automated tests; others are written rules. The framework marks each control as existing, partial or planned, so nothing is claimed that is not yet built.
- **Assurance (how it is checked).** Work is checked by a separate AI review run that starts fresh, without the author's reasoning. For sensitive changes, Claude and OpenAI Codex check each other's work where Codex is available; when it is not, the record says so. A finding is closed only on evidence such as a test result or a cited source.
- **What this is not.** All of this is AI review plus one human owner. It is AI-reviewed, not human-reviewed: no human security expert or human lawyer has reviewed OpenVAPT, and no external or human assessment has been made against any standard. Independent human review is welcome.

## Contributions

Human or AI contributions are welcome under CONTRIBUTING.md. If you use an AI system to produce a contribution, say so in the pull request and name it.
