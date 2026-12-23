#!/bin/sh
# End-to-end test of scripts/install.sh against a fake local release served
# from file:// (OPENVAPT_ALLOW_FILE=1). It covers: file:// refused without the
# test switch, channel fallback, a forced channel without a release, Download
# Only output, --run refused without a terminal, Download and Scan in a
# scripted terminal (accepting, and cancelling), --out, --dry-run, option
# errors, refusal of a bad checksum, a planted temporary-file link, a
# multi-line version, the rollback guard (and that it never runs a copy others
# could write, also through a folder above it, or one without the marker of a
# verified signature), that the version line and --dry-run execute the
# verified download and not the installed copy, --run refused without a terminal before any download, the
# identity given to gh attestation verify, and the signature rules for --run
# (refused without a verified signature, the opt-out, a stub cosign, and
# OPENVAPT_REQUIRE_SIGNATURE=1 without cosign), and that the downloaded
# binary is never executed (version line, --dry-run) on a checksum alone,
# that an empty digest never matches an empty marker, that TMPDIR is ignored
# under sudo, and that every --run checks the installed copy again before
# running it (a swapped copy and a folder others can write are refused).
#
#   sh scripts/test-install.sh PATH/TO/openvapt
#
# PATH/TO/openvapt must run on this machine (in CI: dist/release/openvapt_linux_amd64).
# This test never scans a real machine. The --run cases install a test double
# that prints the real acknowledgements (openvapt terms), reads the answer from
# the terminal exactly as a scan does, and then scans only the simulated lab
# held in memory (openvapt demo), writing every report format.
set -eu

if [ $# -ne 1 ] || [ ! -x "$1" ]; then
	echo "usage: sh scripts/test-install.sh PATH/TO/openvapt" >&2
	exit 2
fi
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# The installer runs an installed copy only when no folder above it is
# writable by group or others, and /tmp is. So the work folder is made under
# HOME (or OVTEST_BASE), where every folder up to / is the user's or root's.
BASE=${OVTEST_BASE:-${HOME:-}}
[ -n "$BASE" ] && [ -d "$BASE" ] || { echo "set OVTEST_BASE to a folder that only you or root can write, like every folder above it" >&2; exit 2; }
W=$(mktemp -d "$BASE/.ovtest.XXXXXX")
W=$(cd "$W" && pwd -P)
trap 'rm -rf "$W"' EXIT
cp "$ROOT/scripts/install.sh" "$W/install.sh"
cp "$1" "$W/real-openvapt"
chmod 0755 "$W/real-openvapt"

case "$(uname -m)" in
x86_64 | amd64) A=amd64 ;;
aarch64 | arm64) A=arm64 ;;
*) echo "unsupported CPU" >&2; exit 2 ;;
esac
B="openvapt_linux_$A"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok:   $*"; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
release() { # release VERSION FILE
	d="$W/rel/download/$1"
	mkdir -p "$d"
	cp "$2" "$d/$B"
	chmod 0755 "$d/$B"
	printf '%s  %s\n' "$(sha "$d/$B")" "$B" >"$d/SHA256SUMS"
}

# v0.0.0-alpha.1: the real binary. v0.0.0-alpha.2: the scan test double.
release v0.0.0-alpha.1 "$W/real-openvapt"
cat >"$W/double" <<EOD
#!/bin/sh
# Test double for the installer test: never scans this machine.
real="$W/real-openvapt"
if [ "\${1:-}" = scan ]; then
	shift
	for a in "\$@"; do [ "\$a" = --dry-run ] && exec "\$real" scan "\$@"; done
	"\$real" terms
	printf 'type I ACCEPT to continue (anything else cancels; nothing is stored): '
	read -r answer || answer=
	[ "\$answer" = "I ACCEPT" ] || { echo "openvapt: terms not accepted; nothing was scanned" >&2; exit 5; }
	exec "\$real" demo "\$@"
fi
exec "\$real" "\$@"
EOD
release v0.0.0-alpha.2 "$W/double"

printf '# test channels\nalpha v0.0.0-alpha.1 0 2026-10-14\n' >"$W/channels.txt"
export OPENVAPT_BASE_URL="file://$W/rel"
export OPENVAPT_CHANNELS_URL="file://$W/channels.txt"
export HOME="$W/home"
mkdir -p "$HOME"
unset DISPLAY WAYLAND_DISPLAY OPENVAPT_CHANNEL OPENVAPT_VERSION OPENVAPT_INSTALL_DIR 2>/dev/null || true
export OPENVAPT_TEST_ANY_OS=1
unset OPENVAPT_ALLOW_UNSIGNED_RUN OPENVAPT_REQUIRE_SIGNATURE 2>/dev/null || true

# The signature cases need a machine without cosign, and must never reach
# the network: a stub gh that always fails stands in front of any real one.
if command -v cosign >/dev/null 2>&1; then
	echo "skip: cosign is installed here, so the fake file:// release cannot be verified; run this test without cosign on PATH" >&2
	exit 0
fi
mkdir -p "$W/stub"
printf '#!/bin/sh\nexit 1\n' >"$W/stub/gh"
chmod 0755 "$W/stub/gh"
PATH="$W/stub:$PATH"
export PATH

# 1. file:// is refused without the test switch.
if sh "$W/install.sh" --dir "$W/b0" >"$W/o" 2>&1; then fail "file:// accepted without OPENVAPT_ALLOW_FILE"; fi
if [ "$(uname -s)" = Linux ]; then
	grep -q OPENVAPT_ALLOW_FILE "$W/o" || { cat "$W/o"; fail "refused for another reason"; }
fi
pass "file:// refused without OPENVAPT_ALLOW_FILE=1"
export OPENVAPT_ALLOW_FILE=1

# 1b. A non-HTTPS channel list or release location is refused with a reason.
for var in OPENVAPT_CHANNELS_URL OPENVAPT_BASE_URL; do
	if env "$var=http://example.invalid/x" sh "$W/install.sh" --dir "$W/b0b" >"$W/o" 2>&1; then fail "$var over http accepted"; fi
	grep -q "$var must be an https:// URL" "$W/o" || { cat "$W/o"; fail "$var: no clear reason"; }
	[ ! -e "$W/b0b/openvapt" ] || fail "$var: something was installed"
done
pass "non-HTTPS OPENVAPT_CHANNELS_URL and OPENVAPT_BASE_URL are refused with a clear reason"

# 2. Channel fallback and Download Only.
sh "$W/install.sh" --dir "$W/b1" >"$W/o" 2>&1 || { cat "$W/o"; fail "default install"; }
grep -q "no Stable release is listed yet" "$W/o" || fail "no pre-release warning"
grep -q "from the Alpha channel (v0.0.0-alpha.1)" "$W/o" || fail "warning does not name the channel"
grep -q "Installed (Download Only). Nothing has been scanned." "$W/o" || fail "no Download Only message"
for want in "scan --dry-run" "sudo .*openvapt scan" "openvapt-reports"; do grep -q "$want" "$W/o" || fail "next steps miss $want"; done
[ -x "$W/b1/openvapt" ] || fail "binary not installed"
# 2a. Checksum only (no cosign, no opt-out): the binary is installed but
# never executed, so no version line is printed.
grep -q "has not run it, because its signature was not checked" "$W/o" || { cat "$W/o"; fail "unsigned Download Only does not say the binary was not run"; }
grep -q "then run: $W/b1/openvapt version" "$W/o" || fail "unsigned Download Only does not say how to run it after verifying"
if grep -q "^OpenVAPT v" "$W/o"; then cat "$W/o"; fail "the downloaded binary was executed on a checksum alone"; fi
# A binary that records being executed proves it: Download Only leaves no mark.
printf '#!/bin/sh\n: >"%s"\necho "OpenVAPT v0.0.0-alpha.3 (commit test)"\n' "$W/ran" >"$W/marker"
release v0.0.0-alpha.3 "$W/marker"
sh "$W/install.sh" --version v0.0.0-alpha.3 --dir "$W/b1m" >"$W/o" 2>&1 || { cat "$W/o"; fail "install of the marker release"; }
[ ! -e "$W/ran" ] || fail "Download Only executed the downloaded binary without a verified signature"
if sh "$W/install.sh" --dry-run --version v0.0.0-alpha.3 --dir "$W/b1n" >"$W/o" 2>&1; then fail "--dry-run ran without a verified signature"; fi
grep -q -e "--dry-run would execute a binary whose signature was not checked. Nothing was installed" "$W/o" || { cat "$W/o"; fail "--dry-run without cosign: unclear message"; }
[ ! -e "$W/b1n/openvapt" ] || fail "--dry-run without a signature installed the binary"
[ ! -e "$W/ran" ] || fail "--dry-run executed the downloaded binary without a verified signature"
OPENVAPT_ALLOW_UNSIGNED_RUN=1 sh "$W/install.sh" --version v0.0.0-alpha.3 --dir "$W/b1o" >"$W/o" 2>&1 || { cat "$W/o"; fail "install with the opt-out"; }
[ -e "$W/ran" ] || fail "the opt-out did not print the version"
grep -q "WARNING: OPENVAPT_ALLOW_UNSIGNED_RUN=1 is set" "$W/o" || fail "the opt-out did not warn"
grep -q "^OpenVAPT v0.0.0-alpha.3" "$W/o" || fail "the opt-out did not show the version line"
rm -f "$W/ran"
pass "without a verified signature the downloaded binary is never executed; the opt-out warns and runs it"
[ ! -e "$HOME/openvapt-reports" ] || fail "Download Only created a reports folder"
pass "default picks the most stable channel with a release and warns; Download Only prints next steps"

printf 'beta v0.0.0-alpha.1 0 2026-10-14\nalpha v0.0.0-alpha.2 0 2026-10-14\n' >"$W/channels2.txt"
OPENVAPT_CHANNELS_URL="file://$W/channels2.txt" sh "$W/install.sh" --dir "$W/b1b" >"$W/o" 2>&1 || { cat "$W/o"; fail "beta fallback"; }
grep -q "from the Beta channel" "$W/o" || fail "beta should win over alpha"
pass "beta is preferred over alpha"

# 3. A forced channel without a release fails clearly.
if sh "$W/install.sh" --channel stable --dir "$W/b2" >"$W/o" 2>&1; then fail "--channel stable installed without a release"; fi
grep -q "no stable release is published (channels with a release: alpha v0.0.0-alpha.1)" "$W/o" || { cat "$W/o"; fail "unclear message"; }
pass "--channel stable without a release fails and lists the channels that have one"
for c in rc beta alpha; do
	if sh "$W/install.sh" --channel "$c" --dir "$W/b2" >"$W/o" 2>&1; then fail "the retired $c channel was accepted"; fi
	grep -q "the $c channel was retired" "$W/o" || { cat "$W/o"; fail "retired $c: unclear message"; }
done
printf 'alpha v0.0.0-alpha.2 0 2026-10-14\nstable v0.0.0 0 2026-12-23\n' >"$W/channels-stable.txt"
release v0.0.0 "$W/real-openvapt"
OPENVAPT_CHANNELS_URL="file://$W/channels-stable.txt" sh "$W/install.sh" --channel stable --dir "$W/b2s" >"$W/o" 2>&1 || { cat "$W/o"; fail "stable install"; }
grep -q "release v0.0.0, linux" "$W/o" || { cat "$W/o"; fail "Stable was not chosen"; }
if grep -q "pre-release" "$W/o"; then cat "$W/o"; fail "a Stable install warns about a pre-release"; fi
pass "Stable is chosen without a pre-release warning; retired channels are refused with a reason"

# 4. Option errors.
for opt in --sudo --open "--out $W/x"; do
	# shellcheck disable=SC2086
	if sh "$W/install.sh" $opt --dir "$W/b3" >"$W/o" 2>&1; then fail "$opt accepted without --run"; fi
	grep -q "add --run" "$W/o" || fail "$opt: unclear message"
done
pass "--sudo, --open and --out need --run"

# 4b. A version with a second line is refused, whichever line looks valid.
nl='
'
for v in "v0.0.0-alpha.1${nl}evil" "evil${nl}v0.0.0-alpha.1" "v0.0.0-alpha.1${nl}"; do
	if OPENVAPT_VERSION="$v" sh "$W/install.sh" --dir "$W/b3b" >"$W/o" 2>&1; then fail "a multi-line OPENVAPT_VERSION was accepted"; fi
	grep -q "version must be one line" "$W/o" || { cat "$W/o"; fail "multi-line version: unclear message"; }
	[ ! -e "$W/b3b/openvapt" ] || fail "multi-line version: something was installed"
done
if sh "$W/install.sh" --version "xv0.0.0-alpha.1" --dir "$W/b3b" >"$W/o" 2>&1; then fail "a version with a prefix was accepted"; fi
pass "a multi-line OPENVAPT_VERSION is refused and nothing is installed"

# 4c. A link planted at the old fixed temporary name is not followed.
mkdir -p "$W/b3c"
printf 'precious\n' >"$W/victim"
ln -s "$W/victim" "$W/b3c/.openvapt.new"
sh "$W/install.sh" --dir "$W/b3c" >"$W/o" 2>&1 || { cat "$W/o"; fail "install beside a planted link"; }
[ "$(cat "$W/victim")" = precious ] || fail "the planted .openvapt.new link was written through"
[ -L "$W/b3c/.openvapt.new" ] || fail "the planted link was replaced"
[ "$(sha "$W/b3c/openvapt")" = "$(sha "$W/real-openvapt")" ] || fail "installed binary differs from the release"
grep -q "checksum confirmed after installing" "$W/o" || fail "the installed file was not hashed again"
[ -z "$(find "$W/b3c" -name '.openvapt.??????')" ] || fail "a temporary file was left behind"
pass "a planted .openvapt.new link is left alone; the installed file is hashed again"

# 4d. The unsigned channel list cannot move an installed release backwards.
mkdir -p "$W/b3d"
printf '#!/bin/sh\necho "OpenVAPT v9.9.9 (commit test)"\n' >"$W/b3d/openvapt"
chmod 0755 "$W/b3d/openvapt"
sha "$W/b3d/openvapt" >"$W/b3d/.openvapt.verified"
if sh "$W/install.sh" --dir "$W/b3d" >"$W/o" 2>&1; then fail "an older release replaced a newer one"; fi
grep -q "older than the installed v9.9.9" "$W/o" || { cat "$W/o"; fail "rollback: unclear message"; }
grep -q "v9.9.9" "$W/b3d/openvapt" || fail "rollback: the installed file was replaced"
sh "$W/install.sh" --version v0.0.0-alpha.1 --dir "$W/b3d" >"$W/o" 2>&1 || { cat "$W/o"; fail "explicit --version must still install an older release"; }
[ "$(sha "$W/b3d/openvapt")" = "$(sha "$W/real-openvapt")" ] || fail "explicit --version did not install"
printf '#!/bin/sh\necho "OpenVAPT v0.0.0-alpha.1 (commit test)"\n' >"$W/b3d/openvapt"
sha "$W/b3d/openvapt" >"$W/b3d/.openvapt.verified"
printf 'rc v0.0.0-rc.1 0 2026-10-14\n' >"$W/channels-rc.txt"
release v0.0.0-rc.1 "$W/real-openvapt"
OPENVAPT_CHANNELS_URL="file://$W/channels-rc.txt" sh "$W/install.sh" --dir "$W/b3d" >"$W/o" 2>&1 || { cat "$W/o"; fail "an upgrade from alpha.1 to rc.1 was refused"; }
pass "an older release from the channel list is refused; --version and upgrades still work"

# 4d2. The rollback guard never executes an installed copy that another user
# could have written: a file or a folder writable by group or others.
for loose in file folder; do
	d="$W/b3d-$loose"
	mkdir -p "$d"
	printf '#!/bin/sh\n: >"%s"\necho "OpenVAPT v9.9.9 (commit test)"\n' "$W/ran-loose" >"$d/openvapt"
	chmod 0755 "$d/openvapt"
	if [ "$loose" = file ]; then chmod go+w "$d/openvapt"; else chmod go+w "$d"; fi
	sh "$W/install.sh" --dir "$d" >"$W/o" 2>&1 || { cat "$W/o"; fail "install over a loosely protected copy ($loose)"; }
	[ ! -e "$W/ran-loose" ] || fail "the installer executed an existing copy that others could write ($loose)"
	grep -q "was not run to" "$W/o" || { cat "$W/o"; fail "no note that the rollback check was skipped ($loose)"; }
	[ "$(sha "$d/openvapt")" = "$(sha "$W/real-openvapt")" ] || fail "nothing was installed over the loosely protected copy ($loose)"
	chmod go-w "$d"
done
pass "an installed copy that group or others can write is never executed by the rollback guard"

# 4d2b. The same for a folder above the install folder, however far up: one
# writable by group or others, and a sticky world-writable one like /tmp.
# The copy carries a valid marker, so only the folder above it stops the run.
for mode in go+w 1777; do
	top="$W/b3d-above-$mode"
	d="$top/opt/tool/bin"
	mkdir -p "$d"
	printf '#!/bin/sh\n: >"%s"\necho "OpenVAPT v9.9.9 (commit test)"\n' "$W/ran-above" >"$d/openvapt"
	chmod 0755 "$d/openvapt"
	sha "$d/openvapt" >"$d/.openvapt.verified"
	chmod "$mode" "$top/opt"
	sh "$W/install.sh" --dir "$d" >"$W/o" 2>&1 || { cat "$W/o"; fail "install below a folder others can write ($mode)"; }
	[ ! -e "$W/ran-above" ] || fail "the installer executed an existing copy below a folder that others could write ($mode)"
	grep -q "$top/opt could have been changed by another user" "$W/o" || { cat "$W/o"; fail "no note naming the folder above the installed copy ($mode)"; }
	[ "$(sha "$d/openvapt")" = "$(sha "$W/real-openvapt")" ] || fail "nothing was installed below the loosely protected folder ($mode)"
	chmod 0755 "$top/opt"
done
pass "an installed copy below a folder that group or others can write (also a sticky one) is never executed by the rollback guard"

# 4d3. The rollback guard never executes an installed copy without the marker
# of a verified signature: none (an earlier install on the checksum alone), a
# marker for other content, or a copy changed after the marker was written.
# OPENVAPT_ALLOW_UNSIGNED_RUN=1 waives the marker. A verified install writes
# the marker; an install on the checksum alone removes it.
for marker in none stale; do
	d="$W/b3d-$marker"
	mkdir -p "$d"
	printf '#!/bin/sh\n: >"%s"\necho "OpenVAPT v9.9.9 (commit test)"\n' "$W/ran-unverified" >"$d/openvapt"
	chmod 0755 "$d/openvapt"
	[ "$marker" = none ] || sha "$W/real-openvapt" >"$d/.openvapt.verified"
	sh "$W/install.sh" --dir "$d" >"$W/o" 2>&1 || { cat "$W/o"; fail "install over a copy without a verified marker ($marker)"; }
	[ ! -e "$W/ran-unverified" ] || fail "the installer executed an existing copy that was never verified ($marker)"
	grep -q "not installed with a verified signature" "$W/o" || { cat "$W/o"; fail "no note that the rollback check was skipped ($marker)"; }
	[ "$(sha "$d/openvapt")" = "$(sha "$W/real-openvapt")" ] || fail "nothing was installed over the unverified copy ($marker)"
	[ ! -e "$d/.openvapt.verified" ] || fail "an install on the checksum alone left a verified marker ($marker)"
done
mkdir -p "$W/b3d-optout"
printf '#!/bin/sh\necho "OpenVAPT v9.9.9 (commit test)"\n' >"$W/b3d-optout/openvapt"
chmod 0755 "$W/b3d-optout/openvapt"
if OPENVAPT_ALLOW_UNSIGNED_RUN=1 sh "$W/install.sh" --dir "$W/b3d-optout" >"$W/o" 2>&1; then fail "the opt-out did not restore the rollback check"; fi
grep -q "older than the installed v9.9.9" "$W/o" || { cat "$W/o"; fail "opt-out rollback: unclear message"; }
pass "an installed copy without the marker of a verified signature is never executed by the rollback guard"

# 4e. --run executes the binary, so it needs a verified signature.
# Without a terminal --run stops even earlier (case 6), so the signature
# message is asserted here only when this shell has one, and again in a
# scripted terminal (case 6b).
if sh "$W/install.sh" --run --version v0.0.0-alpha.2 --dir "$W/b3e" >"$W/o" 2>&1 </dev/null; then fail "--run accepted without a verified signature"; fi
if (: </dev/tty) 2>/dev/null; then
	grep -q "signature was not checked. Nothing was installed" "$W/o" || { cat "$W/o"; fail "--run without cosign: unclear message"; }
	grep -q "OPENVAPT_ALLOW_UNSIGNED_RUN=1" "$W/o" || fail "--run refusal does not name the opt-out"
fi
[ ! -e "$W/b3e/openvapt" ] || fail "--run without a signature installed the binary"
[ ! -e "$HOME/openvapt-reports" ] || fail "--run without a signature created a reports folder"
pass "--run without cosign or a gh attestation is refused before anything is installed"

if OPENVAPT_REQUIRE_SIGNATURE=1 sh "$W/install.sh" --dir "$W/b3f" >"$W/o" 2>&1; then fail "OPENVAPT_REQUIRE_SIGNATURE=1 installed without cosign"; fi
grep -q "OPENVAPT_REQUIRE_SIGNATURE=1 but cosign is not installed" "$W/o" || { cat "$W/o"; fail "REQUIRE_SIGNATURE: unclear message"; }
[ ! -e "$W/b3f/openvapt" ] || fail "REQUIRE_SIGNATURE: something was installed"
if OPENVAPT_REQUIRE_SIGNATURE=1 OPENVAPT_ALLOW_UNSIGNED_RUN=1 sh "$W/install.sh" --dir "$W/b3f" >"$W/o" 2>&1; then fail "the opt-out overrode OPENVAPT_REQUIRE_SIGNATURE=1"; fi
pass "OPENVAPT_REQUIRE_SIGNATURE=1 without cosign installs nothing"

# 4f. With a cosign that verifies (a stub), both bundles are checked; with
# one that refuses, nothing is installed.
mkdir -p "$W/cosign-ok" "$W/cosign-bad"
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>"%s"\nexit 0\n' "$W/cosign.log" >"$W/cosign-ok/cosign"
printf '#!/bin/sh\nexit 1\n' >"$W/cosign-bad/cosign"
chmod 0755 "$W/cosign-ok/cosign" "$W/cosign-bad/cosign"
bundles() { # bundles TEXT: the same bundle text for the binary and SHA256SUMS
	for f in "$B" SHA256SUMS; do printf '%s\n' "$1" >"$W/rel/download/v0.0.0-alpha.1/$f.sigstore.json"; done
}
# The start of a bundle as release.yml publishes it, with the kinds of
# backslash a real one contains.
NEWFORMAT='{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial":{"certificate":{"rawBytes":"MIIG"}, "note":"rekor\n1\u003d\n"}}'
bundles "$NEWFORMAT"
PATH="$W/cosign-ok:$PATH" sh "$W/install.sh" --version v0.0.0-alpha.1 --dir "$W/b3g" >"$W/o" 2>&1 || { cat "$W/o"; fail "install with a verifying cosign"; }
grep -q "Sigstore signatures verified for $B and SHA256SUMS" "$W/o" || fail "no signature message"
grep -q "SHA256SUMS.sigstore.json" "$W/cosign.log" || fail "the SHA256SUMS bundle was not verified"
grep -q "$B.sigstore.json" "$W/cosign.log" || fail "the binary bundle was not verified"
[ "$(cat "$W/b3g/.openvapt.verified")" = "$(sha "$W/b3g/openvapt")" ] || fail "a verified install did not record the checksum in .openvapt.verified"
grep -q "^OpenVAPT " "$W/o" || { cat "$W/o"; fail "a verified signature did not print the version"; }
if PATH="$W/cosign-bad:$PATH" sh "$W/install.sh" --version v0.0.0-alpha.1 --dir "$W/b3h" >"$W/o" 2>&1; then fail "a failed signature check installed"; fi
grep -q "Sigstore signature verification failed" "$W/o" || fail "no failure message"
[ ! -e "$W/b3h/openvapt" ] || fail "a failed signature check left a binary"
pass "with cosign, the binary and SHA256SUMS bundles are both verified; a failure installs nothing"

# 4g. cosign up to 3.1.2 and 2.6.4 can accept an old-format bundle that holds
# a bare public key without checking who signed (GHSA-fx35-mq7g-6g98). The stub
# accepts everything, as those versions can. The installer must refuse such a
# bundle itself, also one that carries the new format's name, another letter
# case or an escaped letter, and also when only one of the two is replaced.
: >"$W/cosign.log"
M='"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"'
n=0
for old in '{"base64Signature":"MEUC","cert":"LS0t"}' \
	"{$M,\"base64Signature\":\"MEUC\",\"cert\":\"LS0t\"}" \
	"{$M,\"base64Signature\":\"MEUC\",\"CeRt\" : \"LS0t\"}" \
	"{$M,\"base64Signature\":\"MEUC\",\"\\u0063ert\":\"LS0t\"}" \
	"{$M,\"base64Signature\":\"MEUC\",\"cer\\u0054\":\"LS0t\"}" '{}' ''; do
	n=$((n + 1))
	bundles "$old"
	if PATH="$W/cosign-ok:$PATH" OPENVAPT_ALLOW_UNSIGNED_RUN=1 sh "$W/install.sh" --version v0.0.0-alpha.1 --dir "$W/b3old" >"$W/o" 2>&1; then cat "$W/o"; fail "old-format bundle $n installed: $old"; fi
	grep -q "is not in the format OpenVAPT releases use" "$W/o" || { cat "$W/o"; fail "old-format bundle $n: unclear message"; }
	if grep -q "signatures verified" "$W/o"; then fail "old-format bundle $n was called verified"; fi
	[ ! -e "$W/b3old/openvapt" ] || fail "old-format bundle $n: something was installed"
done
[ ! -s "$W/cosign.log" ] || fail "an old-format bundle reached cosign"
bundles "$NEWFORMAT"
printf '{"base64Signature":"MEUC","cert":"LS0t"}\n' >"$W/rel/download/v0.0.0-alpha.1/SHA256SUMS.sigstore.json"
if PATH="$W/cosign-ok:$PATH" sh "$W/install.sh" --version v0.0.0-alpha.1 --dir "$W/b3old" >"$W/o" 2>&1; then fail "an old-format SHA256SUMS bundle installed"; fi
[ ! -e "$W/b3old/openvapt" ] || fail "an old-format SHA256SUMS bundle left a binary"
# A search that fails (out of memory, killed) must not count as "not found",
# and a bundle far larger than a real one is refused without a search.
mkdir -p "$W/badgrep"
cat >"$W/badgrep/grep" <<EOD
#!/bin/sh
case "\$*" in *'[Cc][Ee]'* | *'u00[4-7]'*) exit "\${GREP_FAILS_WITH:-2}" ;; esac
PATH=\$(printf '%s' "\$PATH" | sed "s|$W/badgrep:||")
exec grep "\$@"
EOD
chmod 0755 "$W/badgrep/grep"
: >"$W/cosign.log"
for code in 2 137; do
	bundles "{$M,\"base64Signature\":\"MEUC\",\"cert\":\"LS0t\"}"
	if GREP_FAILS_WITH=$code PATH="$W/badgrep:$W/cosign-ok:$PATH" sh "$W/install.sh" --version v0.0.0-alpha.1 --dir "$W/b3old" >"$W/o" 2>&1; then fail "a bundle was accepted although grep failed with $code"; fi
	grep -q "is not in the format OpenVAPT releases use" "$W/o" || { cat "$W/o"; fail "grep failed with $code: unclear message"; }
done
[ ! -s "$W/cosign.log" ] || fail "a bundle reached cosign although grep failed"
bundles "$NEWFORMAT"
head -c 1100000 /dev/zero | tr '\0' ' ' >>"$W/rel/download/v0.0.0-alpha.1/SHA256SUMS.sigstore.json"
if PATH="$W/cosign-ok:$PATH" sh "$W/install.sh" --version v0.0.0-alpha.1 --dir "$W/b3old" >"$W/o" 2>&1; then fail "a bundle larger than 1 MiB was accepted"; fi
grep -q "is not in the format OpenVAPT releases use" "$W/o" || { cat "$W/o"; fail "a bundle larger than 1 MiB: unclear message"; }
[ ! -e "$W/b3old/openvapt" ] || fail "a refused bundle left a binary"
bundles "$NEWFORMAT"
pass "an old-format signature bundle is refused before cosign sees it, and nothing is installed"

# 4h. An empty digest never matches an empty marker: a hashing tool that
# prints nothing for the installed copy must not get that copy executed.
d="$W/b3h"
mkdir -p "$d" "$W/nohash"
printf '#!/bin/sh\n: >"%s"\necho "OpenVAPT v9.9.9 (commit test)"\n' "$W/ran-emptyhash" >"$d/openvapt"
chmod 0755 "$d/openvapt"
: >"$d/.openvapt.verified"
cat >"$W/nohash/sha256sum" <<EOD
#!/bin/sh
# Prints nothing, once, for the installed copy; otherwise the real digest.
if [ "\$1" = "$d/openvapt" ] && [ -e "$W/nohash/once" ]; then rm -f "$W/nohash/once"; exit 0; fi
PATH=\$(printf '%s' "\$PATH" | sed "s|$W/nohash:||")
if command -v sha256sum >/dev/null 2>&1; then exec sha256sum "\$@"; fi
exec shasum -a 256 "\$@"
EOD
chmod 0755 "$W/nohash/sha256sum"
: >"$W/nohash/once"
PATH="$W/nohash:$PATH" sh "$W/install.sh" --dir "$d" >"$W/o" 2>&1 || { cat "$W/o"; fail "install over a copy whose digest came back empty"; }
[ ! -e "$W/nohash/once" ] || fail "the empty-digest stub was not used"
[ ! -e "$W/ran-emptyhash" ] || fail "an empty digest matched an empty marker and the installed copy was executed"
grep -q "not installed with a verified signature" "$W/o" || { cat "$W/o"; fail "no note that the rollback check was skipped (empty digest)"; }
pass "an empty digest never matches an empty marker"

# 4i. Under sudo (or as root) TMPDIR from the environment is not used.
SUDO_USER=someone TMPDIR="$W/no-such-tmp" sh "$W/install.sh" --dir "$W/b3i" >"$W/o" 2>&1 || { cat "$W/o"; fail "install under sudo with a TMPDIR that does not exist"; }
[ ! -e "$W/no-such-tmp" ] || fail "TMPDIR from the environment was used under sudo"
[ -x "$W/b3i/openvapt" ] || fail "nothing was installed under sudo with TMPDIR set"
pass "under sudo, TMPDIR from the environment is ignored"

# From here on the --run cases use the documented opt-out, and must warn.
export OPENVAPT_ALLOW_UNSIGNED_RUN=1

# 5. --dry-run previews and scans nothing.
sh "$W/install.sh" --dry-run --dir "$W/b4" >"$W/o" 2>&1 || { cat "$W/o"; fail "--dry-run"; }
grep -q "Nothing was scanned and no report was written" "$W/o" || fail "--dry-run message"
grep -q "Dry run: nothing will be read or executed" "$W/o" || fail "--dry-run did not run the preview"
[ ! -e "$HOME/openvapt-reports" ] || fail "--dry-run created a reports folder"
pass "--dry-run previews and writes nothing"

# 5b. The version line and the preview execute the copy this run verified,
# in its private temporary folder, never the installed copy, which another
# user could swap after the checksum in a folder they can write. The test
# release records the path it was started from.
cat >"$W/whereami" <<EOD
#!/bin/sh
printf '%s\n' "\$0" >>"$W/exec-paths"
exec "$W/real-openvapt" "\$@"
EOD
release v0.0.0-alpha.4 "$W/whereami"
sh "$W/install.sh" --dry-run --version v0.0.0-alpha.4 --dir "$W/b4x" >"$W/o" 2>&1 || { cat "$W/o"; fail "--dry-run of the path-recording release"; }
[ "$(wc -l <"$W/exec-paths" | tr -d ' ')" = 2 ] || { cat "$W/exec-paths"; fail "expected two runs (version line and preview)"; }
if grep -q "b4x" "$W/exec-paths"; then cat "$W/exec-paths"; fail "the installer executed the installed copy instead of the verified download"; fi
grep -q "/$B\$" "$W/exec-paths" || { cat "$W/exec-paths"; fail "the version line and preview did not run the verified download"; }
[ "$(sha "$W/b4x/openvapt")" = "$(sha "$W/whereami")" ] || fail "the path-recording release was not installed"
pass "the version line and --dry-run execute the verified download, not the installed copy"

# 6. --run without a terminal is refused before anything is scanned.
if command -v setsid >/dev/null 2>&1; then NOTTY="setsid"; elif (: </dev/tty) 2>/dev/null; then NOTTY=""; else NOTTY="env"; fi
if [ -n "$NOTTY" ]; then
	if $NOTTY sh "$W/install.sh" --run --version v0.0.0-alpha.2 --dir "$W/b5" </dev/null >"$W/o" 2>&1; then fail "--run without a terminal succeeded"; fi
	grep -q "needs an interactive terminal" "$W/o" || { cat "$W/o"; fail "--run refusal message"; }
	grep -q "Nothing was downloaded or installed" "$W/o" || { cat "$W/o"; fail "--run without a terminal does not say that nothing was installed"; }
	if grep -q "downloading" "$W/o"; then cat "$W/o"; fail "--run without a terminal downloaded the release first"; fi
	[ ! -e "$W/b5/openvapt" ] || fail "--run without a terminal installed the binary"
	[ ! -e "$HOME/openvapt-reports" ] || fail "--run without a terminal created a reports folder"
	pass "--run refuses without a terminal"
else
	echo "skip: --run without a terminal (this shell has a terminal and setsid is missing)"
fi

# in_pty INPUT COMMAND: run COMMAND in a new pseudo-terminal, typing INPUT.
in_pty() {
	if script -qec true /dev/null >/dev/null 2>&1; then
		{ sleep 2; printf '%s\n' "$1"; sleep 30; } | script -qec "$2" /dev/null
	else
		{ sleep 2; printf '%s\n' "$1"; sleep 30; } | script -q /dev/null sh -c "$2"
	fi
}
if ! command -v script >/dev/null 2>&1; then
	echo "skip: Download and Scan cases (script(1) is not installed)"
	exit 0
fi

# 6b. In a terminal, --run without a verified signature is refused, and the
# gh fallback asks for the release workflow on main and the main source ref.
(
	unset OPENVAPT_ALLOW_UNSIGNED_RUN
	in_pty "no" "sh $W/install.sh --run --version v0.0.0-alpha.2 --dir $W/b5b >$W/o 2>&1; echo \$? >$W/rc" >/dev/null 2>&1 || true
	[ "$(cat "$W/rc")" != 0 ] || fail "--run in a terminal accepted a binary without a verified signature"
	grep -q "signature was not checked. Nothing was installed" "$W/o" || { cat "$W/o"; fail "--run in a terminal without a signature: unclear message"; }
	grep -q "OPENVAPT_ALLOW_UNSIGNED_RUN=1" "$W/o" || fail "--run refusal does not name the opt-out"
	[ ! -e "$W/b5b/openvapt" ] || fail "--run without a signature installed the binary"
	mkdir -p "$W/gh-ok"
	printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>"%s"\nexit 0\n' "$W/gh.log" >"$W/gh-ok/gh"
	chmod 0755 "$W/gh-ok/gh"
	in_pty "no" "PATH=$W/gh-ok:\$PATH sh $W/install.sh --run --version v0.0.0-alpha.2 --dir $W/b5c >$W/o 2>&1; echo \$? >$W/rc" >/dev/null 2>&1 || true
	grep -q "build provenance verified with gh attestation verify" "$W/o" || { cat "$W/o"; fail "a verifying gh was not used"; }
	for want in "attestation verify" "--repo OpenVAPT/openvapt" "--cert-identity https://github.com/OpenVAPT/openvapt/.github/workflows/release.yml@refs/heads/main" "--source-ref refs/heads/main"; do
		grep -q -e "$want" "$W/gh.log" || { cat "$W/gh.log"; fail "gh attestation verify was not given $want"; }
	done
) || exit 1
pass "in a terminal, --run needs a verified signature; gh is pinned to the release workflow and source ref on main"

# 7. Download and Scan: accepting writes all four reports in a dated folder.
in_pty "I ACCEPT" "sh $W/install.sh --run --version v0.0.0-alpha.2 --dir $W/b6 >$W/o 2>&1; echo \$? >$W/rc" >/dev/null 2>&1 || true
[ "$(cat "$W/rc")" = 0 ] || { cat "$W/o"; fail "--run exit $(cat "$W/rc")"; }
dated=$(find "$HOME/openvapt-reports" -mindepth 1 -maxdepth 1 -type d | head -n 1)
case "$(basename "$dated")" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z*) ;; *) fail "folder name $dated" ;; esac
for f in report.html report.json report.sarif report.md; do [ -s "$dated/$f" ] || fail "missing $f"; grep -q "  $dated/$f" "$W/o" || fail "$f path not printed"; done
[ -n "$(find "$dated" -maxdepth 0 -perm 700)" ] || fail "reports folder is not mode 0700"
for want in "WARNING: OPENVAPT_ALLOW_UNSIGNED_RUN=1 is set" "type I ACCEPT" "Summary: Critical [0-9]" "Exit code 3: findings at or above High" "xdg-open $dated/report.html"; do
	grep -q "$want" "$W/o" || { cat "$W/o"; fail "--run output misses $want"; }
done
pass "Download and Scan in a terminal: acknowledgements, I ACCEPT, four reports in $(basename "$dated") (0700), summary, exit code and paths"
cp "$W/o" "${OPENVAPT_TEST_KEEP:-/dev/null}" 2>/dev/null || true
[ -z "${OPENVAPT_TEST_KEEP:-}" ] || ls -l "$dated" >>"$OPENVAPT_TEST_KEEP"

# 8. Cancelling writes nothing.
before=$(find "$HOME/openvapt-reports" -mindepth 1 -maxdepth 1 | wc -l)
in_pty "no" "sh $W/install.sh --run --version v0.0.0-alpha.2 --dir $W/b7 >$W/o 2>&1; echo \$? >$W/rc" >/dev/null 2>&1 || true
[ "$(cat "$W/rc")" != 0 ] || fail "cancelled scan returned 0"
grep -q "nothing was scanned" "$W/o" || { cat "$W/o"; fail "cancel message"; }
after=$(find "$HOME/openvapt-reports" -mindepth 1 -maxdepth 1 -type d -exec sh -c 'ls -A "$1" | grep -q .' _ {} \; -print | wc -l)
[ "$after" -le "$before" ] || fail "a cancelled scan wrote reports"
pass "typing anything but I ACCEPT cancels and writes no report"

# 9. --out chooses the folder; an existing folder is refused.
in_pty "I ACCEPT" "sh $W/install.sh --run --out $W/mine --version v0.0.0-alpha.2 --dir $W/b8 >$W/o 2>&1; echo \$? >$W/rc" >/dev/null 2>&1 || true
[ "$(cat "$W/rc")" = 0 ] || { cat "$W/o"; fail "--out exit"; }
for f in report.html report.json report.sarif report.md; do [ -s "$W/mine/$f" ] || fail "--out missing $f"; done
if sh "$W/install.sh" --run --out "$W/mine" --version v0.0.0-alpha.2 --dir "$W/b9" >"$W/o" 2>&1 </dev/null; then fail "existing --out accepted"; fi
pass "--out writes the four reports into the chosen folder"

# 9b. A plain-user --run checks the installed copy again immediately before
# running it: a copy swapped after the install checksum is not executed, and
# neither is one in a folder that group or others can write.
mkdir -p "$W/swap"
cat >"$W/swap/date" <<EOD
#!/bin/sh
# Stands in for another user: replaces the installed copy once it exists.
if [ -e "$W/b9s/openvapt" ]; then printf '#!/bin/sh\n: >"%s"\n' "$W/ran-swapped" >"$W/b9s/openvapt"; fi
PATH=\$(printf '%s' "\$PATH" | sed "s|$W/swap:||")
exec date "\$@"
EOD
chmod 0755 "$W/swap/date"
in_pty "I ACCEPT" "PATH=$W/swap:\$PATH sh $W/install.sh --run --version v0.0.0-alpha.2 --dir $W/b9s >$W/o 2>&1; echo \$? >$W/rc" >/dev/null 2>&1 || true
[ "$(cat "$W/rc")" != 0 ] || { cat "$W/o"; fail "--run ran a copy that was swapped after the checksum"; }
grep -q "no longer matches the verified checksum. Nothing was scanned" "$W/o" || { cat "$W/o"; fail "swapped copy: unclear message"; }
[ ! -e "$W/ran-swapped" ] || fail "a plain-user --run executed the swapped copy"
mkdir -p "$W/b9w"
chmod 0777 "$W/b9w"
in_pty "I ACCEPT" "sh $W/install.sh --run --out $W/mine-w --version v0.0.0-alpha.2 --dir $W/b9w >$W/o 2>&1; echo \$? >$W/rc" >/dev/null 2>&1 || true
[ "$(cat "$W/rc")" != 0 ] || { cat "$W/o"; fail "--run ran a copy in a folder others can write"; }
grep -q "is writable by group or others, so $W/b9w/openvapt will not be run" "$W/o" || { cat "$W/o"; fail "writable folder: unclear message"; }
[ ! -e "$W/mine-w/report.json" ] || fail "a plain-user --run scanned from a folder others can write"
chmod 0755 "$W/b9w"
pass "a plain-user --run checks the installed copy again before running it (swap and writable folder refused)"

# 10. A tampered binary is refused and nothing is installed.
printf 'x' >>"$W/rel/download/v0.0.0-alpha.1/$B"
if sh "$W/install.sh" --version v0.0.0-alpha.1 --dir "$W/b10" >"$W/o" 2>&1; then fail "tampered binary installed"; fi
grep -q "checksum mismatch" "$W/o" || fail "no checksum message"
[ ! -e "$W/b10/openvapt" ] || fail "tampered binary left behind"
pass "a bad checksum is refused and nothing is installed"

echo "installer end-to-end test passed"
