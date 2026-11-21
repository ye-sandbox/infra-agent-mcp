#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <admin-ssh-target> [stacks-conf-file]" >&2
    exit 1
fi

TARGET="$1"
STACKS_CONF="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CTL_SRC="${SCRIPT_DIR}/../remote/infra-agent-ctl"

scp "$CTL_SRC" "${TARGET}:/tmp/infra-agent-ctl"
ssh "$TARGET" "sudo install -o root -g root -m 0755 /tmp/infra-agent-ctl /usr/local/bin/infra-agent-ctl && rm -f /tmp/infra-agent-ctl && sudo mkdir -p /etc/infra-agent-ctl"

if [[ -n "$STACKS_CONF" ]]; then
    scp "$STACKS_CONF" "${TARGET}:/tmp/stacks.conf"
    ssh "$TARGET" "sudo install -o root -g root -m 0644 /tmp/stacks.conf /etc/infra-agent-ctl/stacks.conf && rm -f /tmp/stacks.conf"
fi

echo "Installed /usr/local/bin/infra-agent-ctl on ${TARGET}."
