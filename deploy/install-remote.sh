#!/usr/bin/env bash
# Installs infra-agent-ctl (and optionally stacks.conf, vmids.conf) on a remote host.
# Files are streamed over stdin, so no predictable paths are created in /tmp.
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <admin-ssh-target> [stacks-conf-file] [vmids-conf-file]" >&2
    exit 1
fi

TARGET="$1"
STACKS_CONF="${2:-}"
VMIDS_CONF="${3:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CTL_SRC="${SCRIPT_DIR}/../remote/infra-agent-ctl"

[[ -f "$CTL_SRC" ]] || { echo "missing $CTL_SRC" >&2; exit 1; }
if [[ -n "$STACKS_CONF" && ! -f "$STACKS_CONF" ]]; then
    echo "stacks config not found: $STACKS_CONF" >&2
    exit 1
fi

if [[ -n "$VMIDS_CONF" && ! -f "$VMIDS_CONF" ]]; then
    echo "vmids config not found: $VMIDS_CONF" >&2
    exit 1
fi

# $1 = local source, $2 = remote destination, $3 = octal mode
push_file() {
    local src="$1" dest="$2" mode="$3"
    ssh "$TARGET" "sudo mkdir -p /etc/infra-agent-ctl && sudo tee '$dest' >/dev/null && sudo chown root:root '$dest' && sudo chmod $mode '$dest'" < "$src"
}

push_file "$CTL_SRC" /usr/local/bin/infra-agent-ctl 0755
if [[ -n "$STACKS_CONF" ]]; then
    push_file "$STACKS_CONF" /etc/infra-agent-ctl/stacks.conf 0644
fi

if [[ -n "$VMIDS_CONF" ]]; then
    push_file "$VMIDS_CONF" /etc/infra-agent-ctl/vmids.conf 0644
fi

echo "Installed /usr/local/bin/infra-agent-ctl on ${TARGET}."
