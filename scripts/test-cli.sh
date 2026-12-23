#!/bin/sh
# End-to-end test of the openvapt command line on Linux: what a new user does
# after installing, with report folders, as a normal user and under sudo.
#
#   sh scripts/test-cli.sh PATH/TO/openvapt
#
# It never assesses the machine it runs on. Every scan is of the simulated
# lab held in memory (openvapt demo); scan is used only with --dry-run, which
# prints what a scan would read and reads none of it.
set -eu

if [ $# -ne 1 ] || [ ! -x "$1" ]; then
	echo "usage: sh scripts/test-cli.sh PATH/TO/openvapt" >&2
	exit 2
fi
T=$(mktemp -d)
mkdir "$T/bin"
cp "$1" "$T/bin/openvapt"
BIN="$T/bin/openvapt"
# On PATH for this user, but not for sudo: the same as the installer default.
PATH="$T/bin:$PATH"
SUDO_OK=0
if [ "$(id -u)" -ne 0 ] && sudo -n true 2>/dev/null; then SUDO_OK=1; fi
cleanup() {
	# The sudo cases leave folders owned by root inside the temporary folder.
	if [ "$SUDO_OK" = 1 ]; then sudo -n rm -rf "$T"; else rm -rf "$T"; fi
}
trap cleanup EXIT
export HOME="$T/home"
mkdir -p "$HOME" "$T/work"
cd "$T/work"
PWD=$(pwd)

fail() { echo "FAIL: $1" >&2; [ -f "$T/out" ] && tail -40 "$T/out" >&2; exit 1; }
# run WANT ARGS...: runs openvapt, checks the exit code, keeps the output.
run() {
	want=$1; shift
	code=0; "$BIN" "$@" >"$T/out" 2>&1 </dev/null || code=$?
	[ "$code" -eq "$want" ] || fail "openvapt $* returned $code, want $want"
}
has() { grep -qF -- "$1" "$T/out" || fail "output lacks: $1"; }

run 3 demo --out before
has "Next Steps:"
has "openvapt plan $PWD/before"
run 0 plan before --top 3
has "Showing 3 of"
run 0 plan before/report.json --format md --top 0
has "- [ ] **"
run 0 demo hardened --baseline before --out after
has "Fixed ("
has "Medium, Low or Info. The report lists every one."
run 0 verify after
has "Verified"
run 0 diff before after
has "Still Open (0)"
echo "ok   demo, plan, baseline, verify and diff with report folders"

sed 's/"note": *"[^"]*"/"note": "edited"/' after/report.json >after/edited.json
if cmp -s after/report.json after/edited.json; then fail "the edit changed nothing"; fi
run 5 verify after/edited.json
has "modified after signing"
echo "ok   an edited comparison no longer verifies"

run 0 checks ssh root
has "HOST-SSH-001"
run 0 help teach worksheet
run 0 plan -h
run 2 plna before
has "Did you mean: openvapt plan"
run 2 plan before --severity huge
run 0 scan --dry-run
echo "ok   search, help, mistyped command, bad flag value and dry run"

if [ "$SUDO_OK" = 1 ]; then
	code=0
	# The output file is ours on purpose, so the redirect needs no root. HOME
	# keeps the signing key of this run inside the temporary folder.
	# shellcheck disable=SC2024
	sudo -n env HOME="$T/roothome" "$BIN" demo --out rooted >"$T/out" 2>&1 </dev/null || code=$?
	[ "$code" -eq 3 ] || fail "sudo openvapt demo returned $code, want 3"
	# The command a user is told to run next must work exactly as printed.
	next=$(sed -n 's/.*See what to fix first: *//p' "$T/out")
	case "$next" in "sudo "*" plan $PWD/rooted") ;; *) fail "under sudo the next step is: $next" ;; esac
	if "$BIN" plan rooted >"$T/out" 2>&1; then fail "a report made by root is readable without sudo"; fi
	sh -c "$next --top 1" >"$T/out" 2>&1 </dev/null || fail "the printed next step does not work: $next"
	has "Showing 1 of"
	echo "ok   under sudo the printed next step works"
elif [ -n "${CI:-}" ]; then
	fail "CI has no passwordless sudo, so the sudo cases did not run"
else
	echo "skip sudo cases (no passwordless sudo here)"
fi
echo "all command line tests passed"
