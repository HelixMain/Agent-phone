#!/usr/bin/env bash
# Upgrade proof for agent-phone (MASTER-CHECKLIST section 14).
#
# Installs a previous revision in a fresh venv, runs the suite, replaces the
# tree with the new revision in the SAME venv, repeats the documented install
# steps and runs the suite again. That is the "pull, then install, then test"
# upgrade path: a source-only pull is not a complete upgrade.
#
# Usage:
#   scripts/upgrade_test.sh [previous-revision] [new-revision]
#   defaults: c05de82 HEAD
#   KEEP=1 scripts/upgrade_test.sh     # keep the temp dir
#
# Requires network access for pip (pytest + editable minipae).
set -uo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PREV=${1:-c05de82}
NEW=${2:-HEAD}
MINIPAE_SRC=${MINIPAE_SRC:-$REPO_ROOT/../minipae}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/agent-phone-upgrade.XXXXXX")
SRC="$WORK/agent-phone"
VENV="$WORK/venv"
LOGS="$WORK/logs"
STEP=0
FAIL=0

if [ ! -f "$MINIPAE_SRC/pyproject.toml" ]; then
    echo "UPGRADE_FAILED"
    echo "missing sibling minipae checkout at $MINIPAE_SRC" >&2
    echo "clone it next to agent-phone or set MINIPAE_SRC=/path/to/minipae" >&2
    exit 2
fi

extract() {
    local rev="$1"
    cd "$WORK" || exit 2
    rm -rf "$SRC"
    mkdir -p "$SRC"
    git -C "$REPO_ROOT" archive "$rev" | tar -x -C "$SRC"
}

run_step() {
    local label="$1"
    shift
    STEP=$((STEP + 1))
    local log="$LOGS/step-$STEP.log"
    echo
    echo "### $label"
    printf '    $'
    printf ' %q' "$@"
    printf '\n'
    "$@" >"$log" 2>&1
    local code=$?
    if [ "$code" -eq 0 ]; then
        tail -n 1 "$log" | sed 's/^/    /'
    else
        tail -n 25 "$log" | sed 's/^/    | /'
    fi
    echo "    exit=$code"
    [ "$code" -eq 0 ] || FAIL=1
    return 0
}

# Identity fingerprint: the script is copied INTO the extracted tree and run
# from there, so the OLD revision is measured with OLD code (the previous
# revision predates the script). Output must be byte-identical before/after.
fingerprint() {
    local stage="$1"
    local out="$2"
    STEP=$((STEP + 1))
    echo
    echo "### $stage: identity/binding fingerprint"
    echo "    $ $VENV/bin/python scripts/identity_fingerprint.py"
    mkdir -p "$SRC/scripts"  # the previous revision may predate scripts/
    cp "$REPO_ROOT/scripts/identity_fingerprint.py" "$SRC/scripts/identity_fingerprint.py"
    (cd "$SRC" && "$VENV/bin/python" scripts/identity_fingerprint.py) >"$out" 2>"$LOGS/step-$STEP.log"
    local code=$?
    head -c 200 "$out" | tr '\n' ' ' | sed 's/^/    /'
    echo
    echo "    exit=$code"
    [ "$code" -eq 0 ] || FAIL=1
    return 0
}

install_steps() {
    local stage="$1"
    run_step "$stage: install declared dev/sibling dependencies" \
        "$VENV/bin/python" -m pip install -r requirements-dev.txt
    run_step "$stage: install agent-phone itself (editable)" \
        "$VENV/bin/python" -m pip install -e .
    run_step "$stage: run the test suite" "$VENV/bin/python" -m pytest -q
}

echo "upgrade of agent-phone: $PREV -> $NEW"
echo "workdir: $WORK"

mkdir -p "$LOGS" "$WORK/minipae"
if ! extract "$PREV"; then
    echo "UPGRADE_FAILED"
    echo "could not export previous revision $PREV" >&2
    exit 2
fi
tar -C "$MINIPAE_SRC" \
    --exclude=.git --exclude=__pycache__ --exclude='*.pyc' \
    -cf - . | tar -x -C "$WORK/minipae"

run_step "0. create the machine venv (outside the checkout)" python3 -m venv "$VENV"

cd "$SRC" || exit 2
install_steps "before upgrade ($PREV)"
fingerprint "before upgrade ($PREV)" "$WORK/fingerprint-before.json"

# The pull: replace the source tree with the new revision, same venv.
if ! extract "$NEW"; then
    echo "UPGRADE_FAILED"
    echo "could not export new revision $NEW" >&2
    exit 2
fi
cd "$SRC" || exit 2
install_steps "after pull ($NEW)"
fingerprint "after pull ($NEW)" "$WORK/fingerprint-after.json"
if ! cmp -s "$WORK/fingerprint-before.json" "$WORK/fingerprint-after.json"; then
    echo
    echo "    identity fingerprint CHANGED across the upgrade:"
    diff "$WORK/fingerprint-before.json" "$WORK/fingerprint-after.json" | sed 's/^/    /' || true
    FAIL=1
else
    echo "    identity fingerprint unchanged (npub, sid_id, card_id, card_hash, acting_hash, canonical body)"
fi

echo
if [ "$FAIL" -eq 0 ]; then
    echo "UPGRADE_OK"
else
    echo "UPGRADE_FAILED"
fi
if [ "$FAIL" -ne 0 ] || [ "${KEEP:-0}" = "1" ]; then
    echo "workdir kept for inspection: $WORK"
else
    rm -rf "$WORK"
fi
exit "$FAIL"
