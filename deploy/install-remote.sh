#!/usr/bin/env bash
# Installs infra-agent-ctl (and optionally stacks.conf, vmids.conf, roots.conf,
# repos.conf, git_deploy_key) on a remote host.
# With --setup-user it also provisions the ai-agent user, sudoers and authorized_keys.
# Files are streamed over stdin, so no predictable paths are created in /tmp.
set -euo pipefail

usage() {
    echo "Usage: $0 <admin-ssh-target> [stacks-conf-file] [vmids-conf-file] [--roots <roots-conf>] [--repos <repos-conf>] [--deploy-key <privkey-file>] [--setup-user <pubkey-file>] [--ca-pubkey <ca-pubkey-file>] [--readonly]" >&2
    exit 1
}

POSITIONAL=()
SETUP_KEY_FILE=""
CA_KEY_FILE=""
ROOTS_CONF=""
REPOS_CONF=""
DEPLOY_KEY_FILE=""
READONLY=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --roots)
            [[ $# -ge 2 ]] || usage
            ROOTS_CONF="$2"
            shift 2
            ;;
        --repos)
            [[ $# -ge 2 ]] || usage
            REPOS_CONF="$2"
            shift 2
            ;;
        --deploy-key)
            [[ $# -ge 2 ]] || usage
            DEPLOY_KEY_FILE="$2"
            shift 2
            ;;
        --setup-user)
            [[ $# -ge 2 ]] || usage
            SETUP_KEY_FILE="$2"
            shift 2
            ;;
        --ca-pubkey)
            [[ $# -ge 2 ]] || usage
            CA_KEY_FILE="$2"
            shift 2
            ;;
        --readonly) READONLY=1; shift ;;
        -*) echo "unknown option: $1" >&2; usage ;;
        *) POSITIONAL+=("$1"); shift ;;
    esac
done
[[ ${#POSITIONAL[@]} -ge 1 && ${#POSITIONAL[@]} -le 3 ]] || usage
if [[ $READONLY -eq 1 && -z "$SETUP_KEY_FILE" && -z "$CA_KEY_FILE" ]]; then
    echo "--readonly requires --setup-user or --ca-pubkey" >&2
    exit 1
fi

TARGET="${POSITIONAL[0]}"
STACKS_CONF="${POSITIONAL[1]:-}"
VMIDS_CONF="${POSITIONAL[2]:-}"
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

if [[ -n "$ROOTS_CONF" && ! -f "$ROOTS_CONF" ]]; then
    echo "roots config not found: $ROOTS_CONF" >&2
    exit 1
fi

if [[ -n "$REPOS_CONF" && ! -f "$REPOS_CONF" ]]; then
    echo "repos config not found: $REPOS_CONF" >&2
    exit 1
fi

if [[ -n "$DEPLOY_KEY_FILE" ]]; then
    if [[ ! -f "$DEPLOY_KEY_FILE" ]]; then
        echo "deploy key not found: $DEPLOY_KEY_FILE" >&2
        exit 1
    fi
    if [[ ! -s "$DEPLOY_KEY_FILE" ]]; then
        echo "deploy key is empty: $DEPLOY_KEY_FILE" >&2
        exit 1
    fi
fi

# $1 = local source, $2 = remote destination, $3 = octal mode
push_file() {
    local src="$1" dest="$2" mode="$3"
    # INVARIANT: install sets mode and root ownership on creation so 0600 secrets are never briefly world-readable.
    ssh "$TARGET" "sudo mkdir -p /etc/infra-agent-ctl && sudo install -m $mode -o root -g root /dev/stdin '$dest'" < "$src"
}

# INVARIANT: the key line is embedded in an authorized_keys entry after fixed
# restriction options; it must be a single-line public key so no extra options
# or newline-separated entries can be injected.
read_pubkey() {
    local file="$1" key
    [[ -f "$file" ]] || { echo "public key file not found: $file" >&2; exit 1; }
    [[ $(wc -l < "$file") -le 1 ]] || { echo "public key file must contain exactly one line: $file" >&2; exit 1; }
    key="$(head -n1 "$file")"
    local re='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]+( [A-Za-z0-9@._:+-]+)*$'
    [[ "$key" =~ $re ]] || { echo "not a valid single-line OpenSSH public key: $file" >&2; exit 1; }
    printf '%s' "$key"
}

# Emits a root-run, idempotent provisioning script on stdout.
# $1 = static public key line (optional), $2 = CA public key line (optional), $3 = readonly flag (0|1)
build_setup_script() {
    local key="$1" ca_key="$2" readonly_flag="$3"
    printf 'set -euo pipefail\nKEY=%q\nCA_KEY=%q\nREADONLY=%s\n' "$key" "$ca_key" "$readonly_flag"
    printf '%s\n' "cat <<'SUDOERS_EOF' > /etc/sudoers.d/.ai-agent.new"
    cat "${SCRIPT_DIR}/sudoers-ai-agent.example"
    cat <<'REMOTE_EOF'
SUDOERS_EOF
id ai-agent >/dev/null 2>&1 || useradd --create-home --shell /bin/bash ai-agent
# INVARIANT: validate before activating; a broken sudoers file locks out sudo.
chmod 0440 /etc/sudoers.d/.ai-agent.new
if ! visudo -cf /etc/sudoers.d/.ai-agent.new >/dev/null; then
    rm -f /etc/sudoers.d/.ai-agent.new
    echo "sudoers validation failed; nothing activated" >&2
    exit 1
fi
mv /etc/sudoers.d/.ai-agent.new /etc/sudoers.d/ai-agent
home="$(getent passwd ai-agent | cut -d: -f6)"
install -d -m 0700 -o ai-agent -g ai-agent "$home/.ssh"
if [[ -n "$KEY" ]]; then
    # Overwrite (not append) so re-runs are idempotent and stale keys are removed.
    printf 'command="sudo -n /usr/local/bin/infra-agent-ctl",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty %s\n' "$KEY" > "$home/.ssh/authorized_keys"
    chown ai-agent:ai-agent "$home/.ssh/authorized_keys"
    chmod 0600 "$home/.ssh/authorized_keys"
fi
if [[ -n "$CA_KEY" ]]; then
    install -d -m 0755 -o root -g root /etc/ssh/sshd_config.d /etc/ssh/auth_principals
    printf '%s\n' "$CA_KEY" > /etc/ssh/openbao_user_ca.pub
    chmod 0644 /etc/ssh/openbao_user_ca.pub
    printf '%s\n' "ai-agent" > /etc/ssh/auth_principals/ai-agent
    chmod 0644 /etc/ssh/auth_principals/ai-agent
    cat <<'SSHD_CA_EOF' > /etc/ssh/sshd_config.d/90-openbao-ca.conf
TrustedUserCAKeys /etc/ssh/openbao_user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
SSHD_CA_EOF
    chmod 0644 /etc/ssh/sshd_config.d/90-openbao-ca.conf
    # INVARIANT: validate sshd config before reloading so a bad drop-in never breaks SSH access.
    if ! sshd -t; then
        rm -f /etc/ssh/sshd_config.d/90-openbao-ca.conf
        echo "sshd -t failed; reverted 90-openbao-ca.conf" >&2
        exit 1
    fi
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet ssh; then
            systemctl reload ssh
        elif systemctl is-active --quiet sshd; then
            systemctl reload sshd
        fi
    fi
fi
if [[ "$READONLY" == 1 ]]; then
    mkdir -p /etc/infra-agent-ctl
    echo readonly > /etc/infra-agent-ctl/mode
else
    rm -f /etc/infra-agent-ctl/mode
fi
REMOTE_EOF
}

PUBKEY=""
if [[ -n "$SETUP_KEY_FILE" ]]; then
    PUBKEY="$(read_pubkey "$SETUP_KEY_FILE")"
fi
CA_PUBKEY=""
if [[ -n "$CA_KEY_FILE" ]]; then
    CA_PUBKEY="$(read_pubkey "$CA_KEY_FILE")"
fi

push_file "$CTL_SRC" /usr/local/bin/infra-agent-ctl 0755
if [[ -n "$STACKS_CONF" ]]; then
    push_file "$STACKS_CONF" /etc/infra-agent-ctl/stacks.conf 0644
fi

if [[ -n "$VMIDS_CONF" ]]; then
    push_file "$VMIDS_CONF" /etc/infra-agent-ctl/vmids.conf 0644
fi

if [[ -n "$ROOTS_CONF" ]]; then
    push_file "$ROOTS_CONF" /etc/infra-agent-ctl/roots.conf 0644
fi

if [[ -n "$REPOS_CONF" ]]; then
    push_file "$REPOS_CONF" /etc/infra-agent-ctl/repos.conf 0644
fi

if [[ -n "$DEPLOY_KEY_FILE" ]]; then
    push_file "$DEPLOY_KEY_FILE" /etc/infra-agent-ctl/git_deploy_key 0600
fi

if [[ -n "$SETUP_KEY_FILE" || -n "$CA_KEY_FILE" ]]; then
    build_setup_script "$PUBKEY" "$CA_PUBKEY" "$READONLY" | ssh "$TARGET" "sudo bash -s"
    echo "Provisioned ai-agent user, sudoers and SSH auth on ${TARGET}."
fi

echo "Installed /usr/local/bin/infra-agent-ctl on ${TARGET}."
