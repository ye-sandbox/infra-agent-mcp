#!/usr/bin/env bash
# Batch-updates /usr/local/bin/infra-agent-ctl across multiple hosts by invoking
# deploy/install-remote.sh for each validated administrative SSH target.
set -euo pipefail

usage() {
    cat >&2 <<EOF
Usage: $0 [--targets <file>] [--dry-run] [--setup-user <pubkey-file>] [--readonly] [admin-ssh-target ...]
EOF
    exit "${1:-1}"
}

# INVARIANT: reject leading '-' to prevent SSH/CLI flag injection and disallow
# whitespace or shell metacharacters in [user@]host targets.
validate_target() {
    local target="$1"
    local re='^([a-zA-Z0-9][a-zA-Z0-9._-]*@)?[a-zA-Z0-9][a-zA-Z0-9._-]*$'
    if [[ ! "$target" =~ $re ]]; then
        echo "invalid SSH target: '$target'" >&2
        exit 1
    fi
}

TARGETS_FILE=""
DRY_RUN=0
SETUP_KEY_FILE=""
READONLY=0
TARGETS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--targets)
            [[ $# -ge 2 ]] || usage 1
            TARGETS_FILE="$2"
            shift 2
            ;;
        -n|--dry-run)
            DRY_RUN=1
            shift
            ;;
        --setup-user)
            [[ $# -ge 2 ]] || usage 1
            SETUP_KEY_FILE="$2"
            shift 2
            ;;
        --readonly)
            READONLY=1
            shift
            ;;
        -h|--help)
            usage 0
            ;;
        --)
            shift
            while [[ $# -gt 0 ]]; do
                TARGETS+=("$1")
                shift
            done
            ;;
        -*)
            echo "unknown option: $1" >&2
            usage 1
            ;;
        *)
            TARGETS+=("$1")
            shift
            ;;
    esac
done

if [[ $READONLY -eq 1 && -z "$SETUP_KEY_FILE" ]]; then
    echo "--readonly requires --setup-user" >&2
    exit 1
fi

if [[ -n "$SETUP_KEY_FILE" && ! -f "$SETUP_KEY_FILE" ]]; then
    echo "public key file not found: $SETUP_KEY_FILE" >&2
    exit 1
fi

if [[ -n "$TARGETS_FILE" ]]; then
    [[ -f "$TARGETS_FILE" ]] || { echo "targets file not found: $TARGETS_FILE" >&2; exit 1; }
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "$line" ]] && continue
        TARGETS+=("$line")
    done < "$TARGETS_FILE"
fi

if [[ ${#TARGETS[@]} -eq 0 ]]; then
    echo "no targets specified" >&2
    usage 1
fi

for target in "${TARGETS[@]}"; do
    validate_target "$target"
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SCRIPT="${SCRIPT_DIR}/install-remote.sh"
[[ -f "$INSTALL_SCRIPT" ]] || { echo "missing $INSTALL_SCRIPT" >&2; exit 1; }

EXTRA_ARGS=()
if [[ -n "$SETUP_KEY_FILE" ]]; then
    EXTRA_ARGS+=(--setup-user "$SETUP_KEY_FILE")
fi
if [[ $READONLY -eq 1 ]]; then
    EXTRA_ARGS+=(--readonly)
fi

if [[ $DRY_RUN -eq 1 ]]; then
    for target in "${TARGETS[@]}"; do
        printf '[DRY-RUN]'
        printf ' %q' "$INSTALL_SCRIPT" "$target"
        if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
            printf ' %q' "${EXTRA_ARGS[@]}"
        fi
        printf '\n'
    done
    echo "Dry run complete: ${#TARGETS[@]} target(s) validated."
    exit 0
fi

ok_count=0
fail_count=0
for target in "${TARGETS[@]}"; do
    echo "=== Updating ${target} ==="
    if bash "$INSTALL_SCRIPT" "$target" "${EXTRA_ARGS[@]}"; then
        echo "[OK] ${target}"
        ok_count=$((ok_count + 1))
    else
        rc=$?
        echo "[FAIL] ${target} (exit ${rc})" >&2
        fail_count=$((fail_count + 1))
    fi
done

echo "Summary: ${ok_count}/${#TARGETS[@]} succeeded, ${fail_count} failed."
[[ $fail_count -eq 0 ]] || exit 1
