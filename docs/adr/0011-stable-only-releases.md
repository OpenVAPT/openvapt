# ADR 0011: Stable-Only Releases

Status: Accepted (2026-12-23, the owner's decision in chat). Supersedes ADR 0007. Policy text: AGENTS.md section 5; code: `internal/channels`, `cmd/channel`, `.github/workflows/promote.yml` and `release.yml`.

## Decision
Alpha, Beta and Release Candidate are retired, with their waiting times of 7, 7 and 14 days. There is one channel, Stable. A build is released only when every gate passes on its exact commit: green CI, the lab proof, the installer test, an AI legal review that names that version and that commit with no open High risk, the public release sign-off, and verified signatures, provenance and SBOM.

`release/legal-review.json` has a new field, `commit`. Before, a review named the version of an earlier pre-release, and that version stood for one commit. Without pre-releases nothing would tie the review to a build, so the review now names the commit itself. Files under `release/`, `CITATION.cff` and `CHANGELOG.md` are records, not build files, so the review can be merged after the build it covers. Any later change to a build file makes a new build that needs its own review. The order is fixed: the build commit itself already holds the record with the hashes of its legal documents, because its own tests compare them, and a second change that touches only `release/` then names the version and that commit.

The gate compares each legal document of the build commit with the hash in the review, and fails when one differs or is not listed. The promote workflow also needs the `ci` check on that commit to have succeeded, besides running the tests again itself.

The signatures are checked on the release itself: once while it is still a private draft, and once more on the public files before the release is recorded. Before, they were checked on the release of the previous channel.

## Reason
Only Alpha ever had a build. Beta and Release Candidate were never used, so the waiting times gave no real exposure and only delayed fixes. Readers had to learn four channels to download one tool. The gates that produce evidence are kept, and the legal review is tied more closely to the build than before.

## Consequences
No release happens by itself after a merge: the daily workflow does nothing until a review names the newest build. Nobody tests a release before it is Stable except the project itself, so a mistake that the tests and the lab do not show can reach every user. The mitigations are the lab, the command line and installer tests on Linux, a scan of a real machine that the owner controls before the first Stable release, the plain statement that Stable is not free of errors, and a new release for every fix. The v0.2.0 alpha builds stay public as history and remain pre-releases. The history in `release/channels.json` is unchanged.
