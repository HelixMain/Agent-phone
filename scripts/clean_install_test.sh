#!/usr/bin/env bash
# Clean-install proof for agent-phone (MASTER-CHECKLIST section 14).
#
# Copies the committed tree into a fresh temporary directory, creates a
# brand-new venv (never the shared one, never this checkout) and runs the
# documented install steps from docs/operations.md verbatim. Every step's
# exit code is printed; the final line is CLEAN_INSTALL_OK or
# CLEAN_INSTALL_FAILED.
#
# Usage:
#   scripts/clean_install_test.sh [revision]     # default HEAD
#   KEEP=1 scripts/clean_install_test.sh         # keep the temp dir
#
# Requires network access for pip (pytest + editable minipae).
set -uo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
REV=${1:-HEAD}
MINIPAE_SRC=${MINIPAE_SRC:-$REPO_ROOT/../minipae}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/agent-phone-clean-install.XXXXXX")
SRC="$WORK/agent-phone"
LOGS="$WORK/logs"
STEP=0
FAIL=0

if [ ! -f "$MINIPAE_SRC/pyproject.toml" ]; then
    echo "CLEAN_INSTALL_FAILED"
    echo "missing sibling minipae checkout at $MINIPAE_SRC" >&2
    echo "clone it next to agent-phone or set MINIPAE_SRC=/path/to/minipae" >&2
    exit 2
fi

mkdir -p "$SRC" "$LOGS" "$WORK/minipae"
if ! git -C "$REPO_ROOT" archive "$REV" | tar -x -C "$SRC"; then
    echo "CLEAN_INSTALL_FAILED"
    echo "could not export revision $REV from $REPO_ROOT" >&2
    exit 2
fi
tar -C "$MINIPAE_SRC" \
    --exclude=.git --exclude=__pycache__ --exclude='*.pyc' \
    -cf - . | tar -x -C "$WORK/minipae"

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

echo "clean install of agent-phone@$REV"
echo "workdir: $WORK"

cd "$SRC" || exit 2

# Documented install steps (docs/operations.md section 1), run verbatim.
run_step "1. create a fresh venv" python3 -m venv .venv
run_step "2. install declared dev/sibling dependencies" \
    .venv/bin/python -m pip install -r requirements-dev.txt
run_step "3. install agent-phone itself (editable)" \
    .venv/bin/python -m pip install -e .
run_step "4. run the test suite" .venv/bin/python -m pytest -q

echo
if [ "$FAIL" -eq 0 ]; then
    echo "CLEAN_INSTALL_OK"
else
    echo "CLEAN_INSTALL_FAILED"
fi
if [ "$FAIL" -ne 0 ] || [ "${KEEP:-0}" = "1" ]; then
    echo "workdir kept for inspection: $WORK"
else
    rm -rf "$WORK"
fi
exit "$FAIL"
