#!/usr/bin/env bash
set -euo pipefail

# Idempotent post-provision bootstrap for Proxmox LXC containers managed by iac/proxmox.
# Usage (from workstation):
#   ssh -T root@<lxc-ip> 'bash -s -- --profile ai --pull qwen3:4b' < iac/proxmox/scripts/setup-lxc.sh

PROFILE="ai"
ADMIN_USER="ops"
STACK_ROOT="/opt/stacks"
ALLOW_FROM=""
UFW_ENABLED=1
PULL_MODELS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="${2:?missing value for --profile}"
      shift 2
      ;;
    --admin-user)
      ADMIN_USER="${2:?missing value for --admin-user}"
      shift 2
      ;;
    --stack-root)
      STACK_ROOT="${2:?missing value for --stack-root}"
      shift 2
      ;;
    --allow-from)
      ALLOW_FROM="${2:?missing value for --allow-from}"
      shift 2
      ;;
    --no-ufw)
      UFW_ENABLED=0
      shift
      ;;
    --pull)
      PULL_MODELS+=("${2:?missing value for --pull}")
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--profile ai|docker|base] [--admin-user ops] [--stack-root /opt/stacks] [--allow-from CIDR] [--no-ufw] [--pull MODEL]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

case "$PROFILE" in
  ai|docker|base) ;;
  *)
    echo "Invalid --profile '$PROFILE' (expected: ai, docker, base)" >&2
    exit 2
    ;;
esac

if [[ "$(id -u)" -ne 0 ]]; then
  echo "This script must run as root inside the LXC container." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  git \
  gnupg \
  openssh-server \
  sudo \
  ufw

if ! id -u "$ADMIN_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash -G sudo "$ADMIN_USER"
fi
echo "${ADMIN_USER} ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/90-${ADMIN_USER}"
chmod 0440 "/etc/sudoers.d/90-${ADMIN_USER}"

if [[ -f /root/.ssh/authorized_keys ]]; then
  install -d -m 0700 -o "$ADMIN_USER" -g "$ADMIN_USER" "/home/${ADMIN_USER}/.ssh"
  install -m 0600 -o "$ADMIN_USER" -g "$ADMIN_USER" /root/.ssh/authorized_keys "/home/${ADMIN_USER}/.ssh/authorized_keys"
fi

if ! id -u ai-agent >/dev/null 2>&1; then
  useradd -m -s /bin/bash -c "infra-agent-mcp restricted SSH account" ai-agent
fi
install -d -m 0700 -o ai-agent -g ai-agent /home/ai-agent/.ssh

install -d -m 0755 /etc/infra-agent-ctl
cat > /etc/infra-agent-ctl/.lxc-ready <<EOF
provisioned_by=iac/proxmox
profile=${PROFILE}
stack_root=${STACK_ROOT}
EOF
chmod 0644 /etc/infra-agent-ctl/.lxc-ready

if [[ "$PROFILE" == "ai" ]]; then
  if ! command -v ollama >/dev/null 2>&1; then
    curl -fsSL https://ollama.com/install.sh | sh
  fi

  # INVARIANT: Constrain concurrency and loaded models by default so 4B-class
  # models do not exhaust memory on compact LXC containers.
  install -d -m 0755 /etc/systemd/system/ollama.service.d
  cat > /etc/systemd/system/ollama.service.d/override.conf <<'EOF'
[Service]
Environment="OLLAMA_HOST=0.0.0.0:11434"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_MAX_LOADED_MODELS=1"
Environment="OLLAMA_KEEP_ALIVE=5m"
EOF
  systemctl daemon-reload
  systemctl enable --now ollama

  for model in "${PULL_MODELS[@]}"; do
    ollama pull "$model"
  done
elif [[ "$PROFILE" == "docker" ]]; then
  install -d -m 0755 "$STACK_ROOT"
  if ! command -v docker >/dev/null 2>&1; then
    curl -fsSL https://get.docker.com | sh
  fi
  systemctl enable --now docker
  usermod -aG docker "$ADMIN_USER"
fi

if [[ "$UFW_ENABLED" -eq 1 ]]; then
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow 22/tcp
  if [[ "$PROFILE" == "ai" ]]; then
    if [[ -n "$ALLOW_FROM" ]]; then
      ufw allow from "$ALLOW_FROM" to any port 11434 proto tcp
    else
      ufw allow 11434/tcp
    fi
  fi
  ufw --force enable
fi

echo "LXC bootstrap complete (profile=${PROFILE})."
