#!/bin/sh
# OpenVAPT one-command installer.
#
# Download Only (the default): install and verify, scan nothing.
#   curl -fsSL https://raw.githubusercontent.com/OpenVAPT/openvapt/main/scripts/install.sh | sh
# Download and Scan: install, verify, then scan THIS machine and write every report.
#   curl -fsSL https://raw.githubusercontent.com/OpenVAPT/openvapt/main/scripts/install.sh | sh -s -- --run
#
# What it does, in order (read it before running it):
#   1. Checks this is Linux on amd64 or arm64.
#   2. Reads the public release list and picks the newest Stable release, or
#      uses --version vX.Y.Z. While no Stable release exists it picks the
#      last pre-release and warns you.
#   3. Downloads the binary and SHA256SUMS from GitHub Releases over HTTPS.
#   4. Verifies the SHA-256 checksum (always) and the Sigstore signatures of
#      the binary and of SHA256SUMS (when cosign is installed). Any mismatch
#      stops the install. Without cosign the checksum is the only check, and
#      it comes from the same place as the binary.
#   5. Installs the binary to ~/.local/bin (or /usr/local/bin as root) through
#      a randomly named temporary file, and hashes the installed file again.
#      It prints the installed version only when the signature was verified
#      (or OPENVAPT_ALLOW_UNSIGNED_RUN=1 is set); otherwise it does not
#      execute the binary and tells you how to verify it first. For the
#      version line and for --dry-run it runs the verified download in its
#      own private temporary folder, not the installed copy.
#      It refuses to replace a newer installed release with an older one
#      unless you name the release with --version. To learn the installed
#      release it runs the installed copy, and only when that copy, its
#      folder and every folder above it belong to you or root, are not
#      writable by group or others, and the copy still has the SHA-256 that an earlier run of this installer recorded
#      in .openvapt.verified beside it after verifying its signature (or
#      OPENVAPT_ALLOW_UNSIGNED_RUN=1 is set); otherwise it skips that check
#      and says so.
#   6. With --run only: starts a read-only scan of THIS machine. The scan
#      shows the acknowledgements and waits for you to type I ACCEPT on the
#      terminal; the installer never accepts for you. Reports (html, json,
#      sarif, md; report.json is signed) go to
#      ~/openvapt-reports/<UTC time>/ (mode 0700).
#      Immediately before the scan, with or without --sudo, it hashes the
#      installed copy again and refuses to run it when the copy, its folder
#      or a folder above it is writable by group or others or belongs to
#      another user.
#
# It scans nothing unless you pass --run. It sends nothing anywhere except
# the downloads from GitHub, stores nothing except the binary, the one-line
# marker .openvapt.verified beside it (the verified SHA-256) and, with
# --run, the reports and the report signing key, and needs no root unless
# you choose a system folder or --sudo (which applies to the scan only).
# Downloads come from GitHub, a third party. This script is part of OpenVAPT:
# provided free, as is, with no warranty, and run 100% at your own risk under
# the EULA and the OpenVAPT Source-Available Licence 1.3 (own use only).
#
# Options:
#   --channel stable   require a Stable release (the only channel since 2026-12-23)
#   --version vX.Y.Z   install this exact release instead
#   --dir DIR          install into DIR (default ~/.local/bin, or /usr/local/bin as root)
#   --run              Download and Scan: after installing, scan THIS machine interactively
#   --sudo             with --run: run only the scan with sudo, for full coverage
#   --out DIR          with --run: write the reports into DIR (must not exist yet)
#   --open             with --run: open report.html with xdg-open, only in a desktop session
#   --dry-run          after installing, preview what a scan would read and run; scan nothing
#   --help             show this help
# Environment: OPENVAPT_CHANNEL, OPENVAPT_VERSION, OPENVAPT_INSTALL_DIR, OPENVAPT_BASE_URL
# (releases location) and OPENVAPT_CHANNELS_URL (channel list location), for mirrors and tests.
# OPENVAPT_REQUIRE_SIGNATURE=1 refuses to install unless cosign verifies the Sigstore signature.
# --run executes the downloaded binary (as root with --sudo), so it needs a verified signature:
# cosign, or "gh attestation verify" when the GitHub CLI is signed in. --dry-run executes it too
# and needs cosign. OPENVAPT_ALLOW_UNSIGNED_RUN=1 lets both continue on the checksum alone, with a
# warning. Without a verified signature or that setting, the installer never executes the
# downloaded binary: Download Only prints where it was installed and how to verify it, and
# does not print its version.
# OPENVAPT_ALLOW_FILE=1 permits file:// locations (offline tests only); otherwise HTTPS only.
# OPENVAPT_TEST_ANY_OS=1, honoured only with OPENVAPT_ALLOW_FILE=1, skips the Linux check so
# the installer's own tests can run on a developer's machine.

# Everything runs inside main, called on the last line, so a partially
# downloaded script does nothing at all.
set -eu

REPO_URL="https://github.com/OpenVAPT/openvapt"
# Only the release workflow on main may have signed a release.
SIGNER='^https://github\.com/OpenVAPT/openvapt/\.github/workflows/release\.yml@refs/heads/main$'
# The same identity, written out for "gh attestation verify --cert-identity".
SIGNER_ID="https://github.com/OpenVAPT/openvapt/.github/workflows/release.yml@refs/heads/main"
SOURCE_REF="refs/heads/main"
ISSUER="https://token.actions.githubusercontent.com"

say() { printf '%s\n' "$*"; }
err() { printf 'openvapt-install: %s\n' "$*" >&2; }
die() {
	err "$*"
	exit 1
}

# usage is a copy of the header, so --help also works when piped into sh.
usage() {
	cat <<'EOF_USAGE'
OpenVAPT one-command installer

Download Only (the default): install and verify, scan nothing.
  curl -fsSL https://raw.githubusercontent.com/OpenVAPT/openvapt/main/scripts/install.sh | sh
Download and Scan: install, verify, then scan THIS machine and write every report.
  curl -fsSL https://raw.githubusercontent.com/OpenVAPT/openvapt/main/scripts/install.sh | sh -s -- --run

Options:
  --channel stable   require a Stable release (the only channel)
  --version vX.Y.Z   install this exact release instead
  --dir DIR          install into DIR (default ~/.local/bin, or /usr/local/bin as root)
  --run              Download and Scan: after installing, scan THIS machine interactively
  --sudo             with --run: run only the scan with sudo, for full coverage
  --out DIR          with --run: write the reports into DIR (must not exist yet)
  --open             with --run: open report.html with xdg-open, only in a desktop session
  --dry-run          after installing, preview what a scan would read and run; scan nothing
  --help             show this help

It verifies the SHA-256 checksum (always) and the Sigstore signature (when
cosign is installed). --run executes the downloaded binary, so it needs a
verified signature (cosign, or gh attestation verify); --dry-run executes it
too and needs cosign; unless you set OPENVAPT_ALLOW_UNSIGNED_RUN=1. Without a
verified signature the installer does not execute the binary at all, not even
to print its version. It scans nothing unless you pass --run, and the scan
always shows the acknowledgements and waits for you to type I ACCEPT on the
terminal; the installer never accepts for you. Reports go to
~/openvapt-reports/<UTC time>/ unless you pass --out. Provided free, as is,
100% at your own risk.
EOF_USAGE
}

fetch() { # fetch URL FILE
	# HTTPS only, also across redirects. file:// is accepted only when
	# OPENVAPT_ALLOW_FILE=1, for the installer's own offline tests.
	case "$1" in
	https://*) ;;
	file://*) [ "${OPENVAPT_ALLOW_FILE:-0}" = 1 ] || die "file:// URLs need OPENVAPT_ALLOW_FILE=1 (tests only)" ;;
	*) die "refusing a non-HTTPS URL" ;;
	esac
	if command -v curl >/dev/null 2>&1; then
		if [ "${OPENVAPT_ALLOW_FILE:-0}" = 1 ]; then
			curl -fsSL --proto '=https,file' --proto-redir '=https' --tlsv1.2 --retry 2 -o "$2" "$1"
		else
			curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 2 -o "$2" "$1"
		fi
	elif command -v wget >/dev/null 2>&1; then
		case "$1" in
		https://*) wget_https "$1" "$2" ;;
		*) die "wget can fetch only https:// URLs; install curl for file:// tests" ;;
		esac
	else
		die "curl or wget is required"
	fi
}

# wget_https URL FILE downloads over HTTPS and follows redirects by hand.
# wget's --https-only applies to recursive downloads only (its manual: "When
# in recursive mode, only HTTPS links are followed"), so it does not stop a
# redirect to http:// here. Each hop is therefore requested with
# --max-redirect=0, and its Location is followed only when it is https://.
# Limit: this needs GNU wget (BusyBox wget has no --max-redirect and stops
# here with an error); curl is used whenever it is installed.
wget_https() {
	wurl=$1
	hops=0
	while :; do
		case "$wurl" in
		https://*) ;;
		*) die "refusing a redirect to a location that is not https://" ;;
		esac
		if wget -q -S --secure-protocol=TLSv1_2 --max-redirect=0 -O "$2" "$wurl" 2>"$TMP/wget.headers"; then
			return 0
		fi
		loc=$(awk 'tolower($1) == "location:" { v = $2 } END { print v }' "$TMP/wget.headers" | tr -d '\r')
		[ -n "$loc" ] || return 1
		hops=$((hops + 1))
		[ "$hops" -le 5 ] || return 1
		case "$loc" in
		/*) wurl="$(printf '%s' "$wurl" | sed 's|^\(https://[^/]*\).*$|\1|')$loc" ;;
		*) wurl=$loc ;;
		esac
	done
}

# check_url NAME URL refuses, with a clear reason, any download location that
# is not https:// (file:// only with OPENVAPT_ALLOW_FILE=1, for tests). It runs
# before any download, so the reason is never hidden by a quiet fetch.
check_url() {
	case "$2" in
	https://*) return 0 ;;
	file://*) [ "${OPENVAPT_ALLOW_FILE:-0}" = 1 ] && return 0 ;;
	esac
	safe=$(printf '%s' "$2" | cut -d: -f1 | tr -cd 'A-Za-z0-9+.-' | cut -c1-20)
	case "$2" in
	file://*) die "$1 must be an https:// URL (got a file URL). file:// is accepted only for offline tests with OPENVAPT_ALLOW_FILE=1." ;;
	esac
	die "$1 must be an https:// URL (got a ${safe:-scheme-less} URL). Refusing to download over anything but HTTPS."
}

sha256() { # sha256 FILE -> hex digest
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		die "sha256sum or shasum is required to verify the download"
	fi
}

# new_format FILE succeeds only for a signature bundle in the format release.yml
# publishes. cosign up to 3.1.2 and 2.6.4 can accept an old-format bundle that
# holds a bare public key without checking who signed it (GHSA-fx35-mq7g-6g98),
# and 3.x falls back to that format even with --new-bundle-format. Whoever
# replaces a release file also chooses its bundle, so the format is checked here
# for every cosign version. The old format needs a "cert" field: refuse it in
# any letter case (Go ignores case) and any escaped letter that could hide it.
# Only "not found" (grep exit 1) counts as clean, so a grep that fails refuses
# the bundle too. Bundles of this project are about 10 KB; 1 MiB is the limit.
new_format() {
	[ "$(wc -c <"$1")" -le 1048576 ] || return 1
	LC_ALL=C grep -q '"mediaType": *"application/vnd\.dev\.sigstore\.bundle' "$1" || return 1
	for hidden in '"[Cc][Ee][Rr][Tt]"' '\\u00[4-7]'; do
		rc=0
		LC_ALL=C grep -q "$hidden" "$1" || rc=$?
		[ "$rc" -eq 1 ] || return 1
	done
}

# fetch_channels downloads the public channel list (release/channels.txt in
# the repository: "<channel> <version> <commit> <date>" per line) once.
fetch_channels() {
	[ -s "$TMP/channels.txt" ] && return 0
	fetch "$CHANNELS_URL" "$TMP/channels.raw" 2>/dev/null || return 1
	tr -d '\r' <"$TMP/channels.raw" >"$TMP/channels.txt"
}

# channel_version prints the version currently published in a channel, or nothing.
channel_version() {
	case "$1" in
	stable | rc | beta | alpha) ;;
	*) return 0 ;;
	esac
	[ -s "$TMP/channels.txt" ] || return 0
	awk -v c="$1" '!/^#/ && $1 == c && $2 ~ /^v/ { print $2; exit }' "$TMP/channels.txt"
}

channel_name() {
	case "$1" in
	stable) printf 'Stable' ;;
	rc) printf 'Release Candidate' ;;
	beta) printf 'Beta' ;;
	alpha) printf 'Alpha' ;;
	esac
}

# choose_release sets VERSION and CHANNEL. A forced channel must have a
# release; otherwise Stable is used. The retired pre-release channels are only
# a fallback for a list that has no Stable release.
choose_release() {
	if ! fetch_channels; then
		die "cannot read the channel list from $CHANNELS_URL. Try again, or choose a release with --version vX.Y.Z"
	fi
	avail=$(awk '!/^#/ && NF >= 2 && $1 ~ /^(stable|rc|beta|alpha)$/ { printf "%s%s %s", sep, $1, $2; sep=", " }' "$TMP/channels.txt")
	[ -n "$avail" ] || avail="none yet"
	if [ -n "$CHANNEL" ]; then
		VERSION=$(channel_version "$CHANNEL")
		[ -n "$VERSION" ] || die "no $CHANNEL release is published (channels with a release: $avail). Leave out --channel to take the newest release, or build from source: $REPO_URL#build-from-source"
		return 0
	fi
	for c in stable rc beta alpha; do
		VERSION=$(channel_version "$c")
		if [ -n "$VERSION" ]; then
			CHANNEL=$c
			break
		fi
	done
	[ -n "$VERSION" ] || die "no release is published in any channel yet. Build from source instead: $REPO_URL#build-from-source"
	if [ "$CHANNEL" != stable ]; then
		say "  WARNING: no Stable release is listed yet, so this installs the newest pre-release,"
		say "  from the $(channel_name "$CHANNEL") channel ($VERSION). Pre-releases may be incomplete or wrong."
		say "  Use it only on a test machine you own or control, 100% at your own risk."
	fi
}

# version_key prints a sortable key for vX.Y.Z or vX.Y.Z-(alpha|beta|rc).N,
# or nothing for anything else (for example a development build).
version_key() {
	printf '%s\n' "$1" | awk '
		NR == 1 && /^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$/ {
			v = substr($0, 2); stage = 4; n = 0
			if (split(v, pre, "-") == 2) {
				split(pre[2], sn, "."); n = sn[2]
				stage = (sn[1] == "alpha") ? 1 : (sn[1] == "beta") ? 2 : 3
			}
			split(pre[1], p, ".")
			printf "%09d%09d%09d%d%09d\n", p[1], p[2], p[3], stage, n
		}'
}

# installed_version prints the release an installed openvapt reports, or nothing.
# Asking means executing a file that this run has not verified, so it is asked
# only when both of these hold. Nobody but root or this user could have put it
# there: the file, its folder and every folder above it up to / belong to root
# or this user and none is writable by group or others (see weak_spot). And an
# earlier run of this installer verified its signature: the marker
# .openvapt.verified beside it, written only after a verified signature, holds
# the SHA-256 the file has now (an earlier install on the checksum alone
# leaves no marker). OPENVAPT_ALLOW_UNSIGNED_RUN=1 waives the marker, never
# the ownership rule. Otherwise the question is skipped, with a note.
installed_version() {
	[ -f "$1" ] && [ -x "$1" ] || return 0
	idir=$(real_dir "$1") || return 0
	ibin="$idir/$(basename "$1")"
	mark="$idir/.openvapt.verified"
	if weak=$(weak_spot "$idir" "$ibin" "$mark"); then
		say "  note: $weak could have been changed by another user, so the installed copy was not run to" >&2
		say "        read its version. The check against installing an older release was skipped." >&2
		return 0
	fi
	# An empty digest (the hashing tool failed or printed nothing) never
	# matches, so an empty marker cannot stand in for a verified signature.
	ihash=$(sha256 "$ibin" 2>/dev/null) || ihash=""
	if [ "${OPENVAPT_ALLOW_UNSIGNED_RUN:-0}" != 1 ] &&
		{ [ -z "$ihash" ] || [ ! -f "$mark" ] || [ -L "$mark" ] || [ "$(cat "$mark" 2>/dev/null)" != "$ihash" ]; }; then
		say "  note: the installed copy was not installed with a verified signature, so it was not run to" >&2
		say "        read its version. The check against installing an older release was skipped." >&2
		return 0
	fi
	"$ibin" version 2>/dev/null | awk 'NR == 1 { for (i = 1; i <= NF; i++) if ($i ~ /^v[0-9]/) { print $i; exit } }' || true
}

# real_dir prints the folder that holds FILE with every symbolic link in the
# path resolved, so the folders that weak_spot walks are the ones the kernel
# will really pass through.
real_dir() {
	(cd "$(dirname "$1")" 2>/dev/null && pwd -P)
}

# weak_spot DIR [FILE...] prints the first path that a user other than root
# or this user could change, and succeeds when there is one: each FILE that
# exists, then DIR and every folder above it up to /. A path is weak when it
# belongs to a third user or is writable by group or others. A sticky
# world-writable folder such as /tmp counts as writable: its owner, or
# whoever created a folder there first, decides what is inside. DIR must be
# the absolute path that real_dir printed.
weak_spot() {
	wdir=$1
	shift
	for wp in "$@"; do
		[ -e "$wp" ] || [ -L "$wp" ] || continue
		if loose_perms "$wp" || ! owned_by_root_or_me "$wp"; then
			printf '%s\n' "$wp"
			return 0
		fi
	done
	case "$wdir" in
	/*) ;;
	*)
		printf '%s\n' "$wdir"
		return 0
		;;
	esac
	while :; do
		if loose_perms "$wdir" || ! owned_by_root_or_me "$wdir"; then
			printf '%s\n' "$wdir"
			return 0
		fi
		[ "$wdir" != / ] || return 1
		wdir=$(dirname "$wdir")
	done
}

# run_verified runs the copy of the binary that this run downloaded and
# verified, in the private temporary folder (mode 0700, created by this
# run), with the given arguments. The installed copy is not used for the
# version line or the preview: in a folder another user can write, it could
# be replaced between the checksum and the run. Where the temporary folder
# does not allow running programs (mounted noexec, exit code 126), the
# installed copy is run instead, but only when weak_spot finds nothing and it
# still has the verified checksum; otherwise nothing runs and the exit code
# is 125.
run_verified() {
	chmod 0700 "$TMP/$BIN" 2>/dev/null || true
	rv=0
	"$TMP/$BIN" "$@" || rv=$?
	[ "$rv" -eq 126 ] || return "$rv"
	rdir=$(real_dir "$DIR/openvapt") || return 125
	if weak=$(weak_spot "$rdir" "$rdir/openvapt"); then
		say "  note: the temporary folder does not allow running programs, and $weak could be changed by"
		say "        another user, so the installed copy was not run either."
		return 125
	fi
	[ "$(sha256 "$rdir/openvapt")" = "$WANT" ] || return 125
	"$rdir/openvapt" "$@"
}

# loose_perms succeeds when group or others may write to FILE (or folder).
loose_perms() {
	# shellcheck disable=SC2012
	case "$(ls -ld "$1" 2>/dev/null | cut -c6,9)" in
	--) return 1 ;;
	*) return 0 ;;
	esac
}

# owned_by_root_or_me succeeds when FILE belongs to root or to this user.
owned_by_root_or_me() {
	# shellcheck disable=SC2012
	owner=$(ls -ldn "$1" 2>/dev/null | awk '{ print $3 }')
	[ "$owner" = 0 ] || [ "$owner" = "$(id -u)" ]
}

# check_before_run refuses to run the installed binary, as any user, when
# another user could have replaced it: the file must still have the verified
# checksum, and neither it, its folder nor any folder above it up to / may be
# writable by group or others or belong to a third user (see weak_spot). It
# sets RUNBIN to the path with every symbolic link resolved, which is the one
# that is then run. The check and the run are separate steps, so this narrows
# the window; it cannot close it in a folder others control.
check_before_run() {
	rdir=$(real_dir "$DIR/openvapt") || die "cannot enter $DIR. Nothing was scanned."
	RUNBIN="$rdir/openvapt"
	if weak=$(weak_spot "$rdir" "$RUNBIN"); then
		if loose_perms "$weak"; then die "$weak is writable by group or others, so $DIR/openvapt will not be run. The file, its folder and every folder above it must be closed to them. Fix it (chmod go-w) or install with --dir into a folder only you or root can write. Nothing was scanned."; fi
		die "$weak belongs to another user, so $DIR/openvapt will not be run. Nothing was scanned."
	fi
	rhash=$(sha256 "$RUNBIN" 2>/dev/null) || rhash=""
	[ -n "$rhash" ] && [ "$rhash" = "$WANT" ] || die "$DIR/openvapt no longer matches the verified checksum. Nothing was scanned."
}

has_tty() {
	# Readable is not enough: in CI and cron /dev/tty exists but cannot be opened.
	(: </dev/tty) 2>/dev/null
}

main() {
	VERSION="${OPENVAPT_VERSION:-}"
	NEWBIN=""
	SIGNED=0
	CHANNEL="${OPENVAPT_CHANNEL:-}"
	CHANNELS_URL="${OPENVAPT_CHANNELS_URL:-https://raw.githubusercontent.com/OpenVAPT/openvapt/main/release/channels.txt}"
	DIR="${OPENVAPT_INSTALL_DIR:-}"
	BASE_URL="${OPENVAPT_BASE_URL:-$REPO_URL/releases}"
	RUN=0
	SUDO=0
	OPEN=0
	DRY=0
	OUT=""
	while [ $# -gt 0 ]; do
		case "$1" in
		--version) [ $# -ge 2 ] || die "--version needs a value"; VERSION="$2"; shift 2 ;;
		--channel) [ $# -ge 2 ] || die "--channel needs a value"; CHANNEL="$2"; shift 2 ;;
		--dir) [ $# -ge 2 ] || die "--dir needs a value"; DIR="$2"; shift 2 ;;
		--out) [ $# -ge 2 ] || die "--out needs a value"; OUT="$2"; shift 2 ;;
		--run) RUN=1; shift ;;
		--sudo) SUDO=1; shift ;;
		--open) OPEN=1; shift ;;
		--dry-run) DRY=1; shift ;;
		-h | --help) usage; exit 0 ;;
		*) die "unknown option: $1 (try --help)" ;;
		esac
	done
	if [ "$RUN" -eq 0 ]; then
		[ "$SUDO" -eq 0 ] || die "--sudo applies only to the scan; add --run (Download and Scan)"
		[ -z "$OUT" ] || die "--out applies only to the scan; add --run (Download and Scan)"
		[ "$OPEN" -eq 0 ] || die "--open applies only to the scan; add --run (Download and Scan)"
	fi
	case "$OUT" in
	"" | /*) ;;
	*) OUT="$(pwd)/$OUT" ;;
	esac

	OS=$(uname -s)
	if [ "${OPENVAPT_TEST_ANY_OS:-0}" = 1 ] && [ "${OPENVAPT_ALLOW_FILE:-0}" = 1 ]; then
		OS=Linux
	fi
	case "$OS" in
	Linux) ;;
	*) die "OpenVAPT runs on Linux only. On other systems, read the code or try 'openvapt demo' after building from source: $REPO_URL" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) die "unsupported CPU $(uname -m); build from source: $REPO_URL" ;;
	esac

	case "$CHANNEL" in
	"" | stable) ;;
	rc | beta | alpha) die "the $CHANNEL channel was retired: OpenVAPT releases Stable only. Leave out --channel, or name an older pre-release with --version" ;;
	*) die "--channel must be stable, got: $CHANNEL" ;;
	esac

	# As root or under sudo, TMPDIR from the environment is not used: it could
	# name a folder that another user controls from above. /tmp is sticky, so
	# only this run can rename or remove the private folder made there.
	if [ "$(id -u)" -eq 0 ] || [ -n "${SUDO_USER:-}" ]; then
		TMP=$(mktemp -d /tmp/openvapt.XXXXXX) || die "cannot create a private temporary folder in /tmp"
	else
		TMP=$(mktemp -d 2>/dev/null || mktemp -d -t openvapt) || die "cannot create a private temporary folder"
	fi
	trap 'rm -rf "$TMP"; [ -z "$NEWBIN" ] || rm -f "$NEWBIN"' EXIT
	trap 'exit 130' INT TERM

	say "OpenVAPT installer"
	check_url OPENVAPT_CHANNELS_URL "$CHANNELS_URL"
	check_url OPENVAPT_BASE_URL "$BASE_URL"
	EXPLICIT=1
	if [ -z "$VERSION" ]; then
		EXPLICIT=0
		choose_release
	fi
	# grep matches line by line, so a value with a second line would pass if
	# any one line looked right. Refuse line breaks first; the pattern then
	# covers the whole value.
	nl='
'
	cr=$(printf '\r')
	case "$VERSION" in
	*"$nl"* | *"$cr"*) die "version must be one line that looks like v1.2.3 or v1.2.3-rc.1" ;;
	esac
	if ! printf '%s\n' "$VERSION" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?'; then
		safe=$(printf '%s' "$VERSION" | tr -cd 'A-Za-z0-9._-' | cut -c1-40)
		die "version must look like v1.2.3 or v1.2.3-rc.1, got: $safe"
	fi

	if [ -z "$DIR" ]; then
		if [ "$(id -u)" -eq 0 ]; then
			DIR=/usr/local/bin
		else
			[ -n "${HOME:-}" ] || die "HOME is not set; choose a folder with --dir"
			DIR="$HOME/.local/bin"
		fi
	fi

	BIN="openvapt_linux_$ARCH"

	# --run ends in a prompt on the terminal. Without one, stop before
	# anything is downloaded or installed.
	if [ "$RUN" -eq 1 ]; then
		has_tty || die "--run needs an interactive terminal to type I ACCEPT, and none is available. Nothing was downloaded or installed. Install without --run, then run 'openvapt scan' yourself in a terminal."
	fi

	# The channel list is a plain file and is not signed, so a stale or
	# altered copy could name an older release, which would still pass every
	# signature check. Never go backwards on its word alone.
	if [ "$EXPLICIT" -eq 0 ]; then
		have=$(installed_version "$DIR/openvapt")
		havekey=$(version_key "$have")
		newkey=$(version_key "$VERSION")
		if [ -n "$havekey" ] && [ -n "$newkey" ] && awk -v a="$newkey" -v b="$havekey" 'BEGIN { exit !((a "") < (b "")) }'; then
			die "the channel list offers $VERSION, which is older than the installed $have. Nothing was installed. To install the older release on purpose, name it: --version $VERSION"
		fi
	fi

	say "  release $VERSION, linux/$ARCH"
	case "$VERSION" in
	*-alpha.* | *-beta.* | *-rc.*)
		say "  WARNING: $VERSION is a pre-release. It may be incomplete or wrong; use it only on test machines, 100% at your own risk." ;;
	esac
	say "  downloading $BIN and SHA256SUMS from $BASE_URL/download/$VERSION/"
	fetch "$BASE_URL/download/$VERSION/$BIN" "$TMP/$BIN" || die "download failed: $BIN"
	fetch "$BASE_URL/download/$VERSION/SHA256SUMS" "$TMP/SHA256SUMS" || die "download failed: SHA256SUMS"

	want=$(awk -v f="$BIN" '$2 == f || $2 == "*" f { print $1; exit }' "$TMP/SHA256SUMS")
	[ -n "$want" ] || die "SHA256SUMS has no entry for $BIN"
	got=$(sha256 "$TMP/$BIN")
	[ "$got" = "$want" ] || die "checksum mismatch for $BIN (expected $want, got $got). Nothing was installed."
	WANT=$want
	say "  checksum verified (sha256 $got)"

	if command -v cosign >/dev/null 2>&1; then
		for f in "$BIN" SHA256SUMS; do
			fetch "$BASE_URL/download/$VERSION/$f.sigstore.json" "$TMP/$f.sigstore.json" || die "download failed: Sigstore bundle for $f"
			new_format "$TMP/$f.sigstore.json" ||
				die "the signature bundle for $f is not in the format OpenVAPT releases use, so its signature was not accepted. Nothing was installed."
			cosign verify-blob --certificate-identity-regexp "$SIGNER" --certificate-oidc-issuer "$ISSUER" \
				--certificate-github-workflow-repository OpenVAPT/openvapt \
				--bundle "$TMP/$f.sigstore.json" "$TMP/$f" >/dev/null 2>&1 ||
				die "Sigstore signature verification failed for $f. Nothing was installed."
		done
		SIGNED=1
		say "  Sigstore signatures verified for $BIN and SHA256SUMS (built by the OpenVAPT GitHub release workflow)"
	elif [ "${OPENVAPT_REQUIRE_SIGNATURE:-0}" = 1 ]; then
		die "OPENVAPT_REQUIRE_SIGNATURE=1 but cosign is not installed, so the Sigstore signature cannot be checked. Nothing was installed."
	else
		say "  WARNING: cosign is not installed, so the Sigstore signature was NOT checked."
		say "           The checksum came from the same place as the binary, so on its own it does not"
		say "           show who built it. For an independent check see $REPO_URL#verify"
	fi

	# The installer executes the downloaded binary in three places: the scan
	# (--run, with --sudo as root), the preview (--dry-run) and the version
	# line after installing. The checksum alone is not enough for any of
	# them, because it comes from the same place as the binary. MAYRUN stays
	# 0 unless a signature was verified or the user opted out.
	MAYRUN=$SIGNED
	if [ "$SIGNED" -eq 0 ]; then
		if [ "$RUN" -eq 1 ] && command -v gh >/dev/null 2>&1 &&
			gh attestation verify "$TMP/$BIN" --repo OpenVAPT/openvapt \
				--cert-identity "$SIGNER_ID" --source-ref "$SOURCE_REF" >/dev/null 2>&1; then
			SIGNED=1
			MAYRUN=1
			say "  build provenance verified with gh attestation verify"
		elif [ "${OPENVAPT_ALLOW_UNSIGNED_RUN:-0}" = 1 ]; then
			MAYRUN=1
			say "  WARNING: OPENVAPT_ALLOW_UNSIGNED_RUN=1 is set. The installer will run a binary whose signature"
			say "           was not checked. Only its checksum matched. This is at your own risk."
		elif [ "$RUN" -eq 1 ]; then
			die "--run would execute a binary whose signature was not checked. Nothing was installed. Install cosign (or sign in to the GitHub CLI so that 'gh attestation verify' works) and run this again, or install without --run and verify the binary yourself ($REPO_URL#verify). To run on the checksum alone, set OPENVAPT_ALLOW_UNSIGNED_RUN=1."
		elif [ "$DRY" -eq 1 ]; then
			die "--dry-run would execute a binary whose signature was not checked. Nothing was installed. Install cosign and run this again, or install without --dry-run, verify the binary yourself ($REPO_URL#verify) and then run: openvapt scan --dry-run. To run on the checksum alone, set OPENVAPT_ALLOW_UNSIGNED_RUN=1."
		fi
	fi

	mkdir -p "$DIR" || die "cannot create $DIR (choose another with --dir)"
	[ ! -d "$DIR/openvapt" ] || die "$DIR/openvapt is a folder; choose another folder with --dir"
	# A fixed temporary name could be planted in advance as a link to another
	# file. mktemp creates a new file with a random name, exclusively.
	NEWBIN=$(mktemp "$DIR/.openvapt.XXXXXX") || die "cannot write to $DIR (choose another with --dir)"
	cat "$TMP/$BIN" >"$NEWBIN" || die "cannot write to $DIR (choose another with --dir)"
	chmod 0755 "$NEWBIN"
	mv -f "$NEWBIN" "$DIR/openvapt" || die "cannot replace $DIR/openvapt"
	NEWBIN=""
	[ "$(sha256 "$DIR/openvapt")" = "$WANT" ] || die "$DIR/openvapt does not match the verified checksum after installing. Do not run it; remove it and try again."
	say "  installed $DIR/openvapt (checksum confirmed after installing)"
	# Record a verified signature for the rollback guard of a later run (see
	# installed_version). A copy installed on the checksum alone gets none.
	rm -f "$DIR/.openvapt.verified"
	if [ "$SIGNED" -eq 1 ]; then
		if NEWBIN=$(mktemp "$DIR/.openvapt.XXXXXX") && printf '%s\n' "$WANT" >"$NEWBIN" && mv -f "$NEWBIN" "$DIR/.openvapt.verified"; then
			NEWBIN=""
		else
			say "  note: could not record the verified checksum in $DIR/.openvapt.verified"
		fi
	fi
	if [ "$MAYRUN" -eq 1 ]; then
		# The verified copy is run, not the installed one (see run_verified).
		rv=0
		run_verified version || rv=$?
		case "$rv" in
		0) ;;
		125) say "  The installer has not run it. Run it yourself: $DIR/openvapt version" ;;
		*) die "the verified binary did not run" ;;
		esac
	else
		say "  The installer has not run it, because its signature was not checked."
		say "  Verify it first ($REPO_URL#verify), then run: $DIR/openvapt version"
	fi

	case ":$PATH:" in
	*":$DIR:"*) CMD=openvapt ;;
	*)
		CMD="$DIR/openvapt"
		say ""
		say "  $DIR is not on your PATH. Add it with:  export PATH=\"$DIR:\$PATH\""
		;;
	esac

	if [ "$DRY" -eq 1 ]; then
		say ""
		say "Dry run: previewing the fixed files, commands and requests a scan would use, and the patterns for the rest. Nothing is scanned."
		run_verified scan --dry-run || die "the dry run did not complete"
		say ""
		say "Dry run finished. Nothing was scanned and no report was written."
		return 0
	fi

	if [ "$RUN" -eq 0 ]; then
		next_steps
		return 0
	fi
	run_scan
}

# next_steps is the Download Only ending: what was done and what to run next.
next_steps() {
	# sudo has its own PATH, which on Ubuntu and others leaves out a folder
	# in your home, so the root command names the file unless it is a system folder.
	case "$DIR" in
	/usr/bin) ROOTCMD=$CMD ;;
	*) ROOTCMD="$DIR/openvapt" ;;
	esac
	say ""
	say "Installed (Download Only). Nothing has been scanned. OpenVAPT checks only this machine,"
	say "read-only, and before every scan it shows the acknowledgements and waits for you to type I ACCEPT."
	say "Next steps, when you are ready:"
	say "  $CMD terms              read the acknowledgements"
	say "  $CMD scan --dry-run     preview what a scan would read and run (fixed items, and patterns for the rest)"
	say "  sudo $ROOTCMD scan     scan this machine (only one you own or control) with full coverage"
	say "  $CMD scan               or scan without root (some checks are Incomplete)"
	case "$VERSION" in
	v0.1.0-alpha.[123])
		# Releases before v0.1.0-alpha.4 have no default reports folder.
		say "Reports: $VERSION writes a new folder openvapt-report-<time> in the folder you run the scan"
		say "from; choose one with --out DIR, for example: sudo $ROOTCMD scan --out ~/openvapt-report"
		say "(openvapt-reports/<UTC time>/ in your home folder is the default from the next release)." ;;
	*)
		say "Reports: a new folder ~/openvapt-reports/<UTC time>/ in the home folder of the user who runs"
		say "the scan, holding report.html, report.json, report.sarif and report.md, readable only by that"
		say "user. With sudo it is the home folder sudo sets (usually root's); when sudo keeps your HOME,"
		say "the folder is given back to you. Add --out DIR to choose another folder." ;;
	esac
	say "Uninstall: rm -f $DIR/openvapt $DIR/.openvapt.verified"
}

# summary_line prints the severity counts from report.json.
summary_line() {
	[ -r "$1" ] || return 0
	awk '
		/"summary"[ ]*:[ ]*\{/ { in_s = 1; next }
		in_s && /\}/ { in_s = 0 }
		in_s {
			line = $0; gsub(/[",]/, "", line); split(line, kv, ":")
			k = kv[1]; gsub(/ /, "", k); v = kv[2]; gsub(/ /, "", v); n[k] = v
		}
		END {
			if ("critical" in n)
				printf "Summary: Critical %s, High %s, Medium %s, Low %s, Passed %s, Incomplete %s, Errors %s\n", n["critical"], n["high"], n["medium"], n["low"], n["passed"], n["incomplete"], n["errors"]
		}' "$1"
}

exit_meaning() {
	case "$1" in
	0) printf 'completed: no finding at or above High and no coverage gap' ;;
	2) printf 'invalid arguments or usage' ;;
	3) printf 'findings at or above High severity were found' ;;
	4) printf 'incomplete coverage: some checks could not observe enough to decide' ;;
	5) printf 'internal error, a check error, the terms were not accepted, or the scan was interrupted' ;;
	6) printf 'the report could not be written' ;;
	*) printf 'unexpected exit code' ;;
	esac
}

# run_scan is the Download and Scan ending. The scan itself shows the
# acknowledgements and reads I ACCEPT from the terminal; this function never
# passes --accept-terms on your behalf.
run_scan() {
	has_tty || die "--run needs an interactive terminal to type I ACCEPT, and none is available. Nothing was scanned. Run '$CMD scan' yourself in a terminal."
	if [ -z "$OUT" ]; then
		[ -n "${HOME:-}" ] || die "HOME is not set, so there is nowhere to write the reports; add --out DIR"
		stamp=$(date -u +%Y%m%dT%H%M%SZ)
		OUT="$HOME/openvapt-reports/$stamp"
		n=2
		while [ -e "$OUT" ]; do
			OUT="$HOME/openvapt-reports/$stamp-$n"
			n=$((n + 1))
		done
	fi
	[ ! -e "$OUT" ] || die "$OUT already exists; reports are never written over. Choose a new folder with --out"
	parent=$(dirname "$OUT")
	(umask 077 && mkdir -p "$parent") || die "cannot create $parent"

	SCAN_AS=user
	if [ "$SUDO" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
		command -v sudo >/dev/null 2>&1 || die "--sudo was given but sudo is not installed. Nothing was scanned."
		SCAN_AS=sudo
	fi

	say ""
	say "Download and Scan: starting a read-only scan of THIS machine only (127.0.0.1)."
	say "Scan only a machine you own or control. Next, OpenVAPT shows the acknowledgements;"
	say "type I ACCEPT to scan, or anything else to cancel. The installer does not answer for you."
	if [ "$SCAN_AS" = sudo ]; then
		say "Why sudo: as root, checks can read protected files such as /etc/shadow and sudo rules."
		say "Only the scan runs with sudo; the install above did not. sudo may ask for your password."
	elif [ "$(id -u)" -ne 0 ]; then
		say "Running as $(id -un) without root: checks that need protected files are reported as"
		say "Incomplete. For full coverage, rerun with --run --sudo."
	fi
	say "Reports folder: $OUT"
	say "This usually takes one to five minutes."

	# The installed copy is checked again immediately before it is run,
	# whoever runs it: with or without sudo, as root or not.
	check_before_run

	status=0
	if [ "$SCAN_AS" = sudo ]; then
		# The terminal is opened by this user on purpose: the scan reads I ACCEPT from it.
		# shellcheck disable=SC2024
		sudo "$RUNBIN" scan --out "$OUT" --format html,json,sarif,md </dev/tty || status=$?
		if [ -d "$OUT" ]; then
			sudo chown -R "$(id -u):$(id -g)" "$OUT" 2>/dev/null || err "could not give $OUT back to $(id -un); it belongs to root"
		fi
	else
		"$RUNBIN" scan --out "$OUT" --format html,json,sarif,md </dev/tty || status=$?
	fi

	say ""
	if [ ! -s "$OUT/report.json" ]; then
		err "no report was written (exit code $status: $(exit_meaning "$status"))."
		return "$status"
	fi
	say "Scan finished."
	summary_line "$OUT/report.json"
	say "Exit code $status: $(exit_meaning "$status")"
	say "Reports (only on this machine, readable only by you):"
	for f in "$OUT"/report.html "$OUT"/report.json "$OUT"/report.sarif "$OUT"/report.md; do
		[ -e "$f" ] && say "  $f"
	done
	say "Open the HTML report in any web browser, for example: xdg-open $OUT/report.html"
	say "Check its signature later with: $CMD verify $OUT/report.json (only report.json is signed)"
	if [ "$OPEN" -eq 1 ]; then
		if [ -z "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ]; then
			say "--open: no desktop session (DISPLAY or WAYLAND_DISPLAY is not set), so nothing was opened."
		elif ! command -v xdg-open >/dev/null 2>&1; then
			say "--open: xdg-open is not installed, so nothing was opened."
		elif [ "$(id -u)" -eq 0 ]; then
			say "--open: not starting a web browser as root."
		else
			xdg-open "$OUT/report.html" >/dev/null 2>&1 || say "--open: xdg-open did not succeed; open the file yourself."
		fi
	fi
	case "$status" in
	0 | 3 | 4) return 0 ;;
	*) return "$status" ;;
	esac
}

main "$@"
