#!/usr/bin/env bash
set -euo pipefail

# Authenticate against OpenBao via AppRole (opentofu-iac), fetch Proxmox VE
# credentials from KV v2 in memory, and invoke OpenTofu without writing .env,
# .tfvars, or leaving secrets in parent shell history or child AppRole env vars.
#
# Required env:
#   BAO_ROLE_ID     AppRole role_id for opentofu-iac
#   BAO_SECRET_ID   AppRole secret_id for opentofu-iac
#
# Optional env:
#   BAO_ADDR                 OpenBao URL (default: https://bao.homelab.yegear.dev)
#   BAO_CACERT               CA bundle path (required for https://10.10.10.1:8200)
#   BAO_NAMESPACE            Optional OpenBao namespace
#   BAO_PROXMOX_SECRET_PATH  KV v2 path (default: secret/infra/proxmox/opentofu)
#
# Usage:
#   iac/proxmox/scripts/tofu-with-bao.sh plan -out=main.tfplan
#   iac/proxmox/scripts/tofu-with-bao.sh apply main.tfplan

umask 077

if [[ $# -eq 0 ]]; then
  echo "Usage: $0 <tofu subcommand> [args...]" >&2
  exit 2
fi

for bin in curl jq tofu; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "Required binary not found in PATH: ${bin}" >&2
    exit 1
  fi
done

BAO_ADDR="${BAO_ADDR:-https://bao.homelab.yegear.dev}"
BAO_ADDR="${BAO_ADDR%/}"
BAO_PROXMOX_SECRET_PATH="${BAO_PROXMOX_SECRET_PATH:-secret/infra/proxmox/opentofu}"

# INVARIANT: Require HTTPS so AppRole credentials and Proxmox tokens never traverse plaintext HTTP.
if [[ "$BAO_ADDR" != https://* ]]; then
  echo "Invalid BAO_ADDR: must start with https://" >&2
  exit 2
fi

if [[ -z "${BAO_ROLE_ID:-}" || -z "${BAO_SECRET_ID:-}" ]]; then
  echo "Missing BAO_ROLE_ID or BAO_SECRET_ID environment variable." >&2
  exit 2
fi

# Normalize secret/<subpath> or secret/data/<subpath> into KV v2 API path secret/data/<subpath>.
raw_path="${BAO_PROXMOX_SECRET_PATH#/}"
raw_path="${raw_path%/}"
if [[ "$raw_path" == *..* || "$raw_path" == *\\* || "$raw_path" == *"?"* || "$raw_path" == *"#"* || "$raw_path" =~ [[:space:]] ]]; then
  echo "Invalid BAO_PROXMOX_SECRET_PATH: forbidden characters detected." >&2
  exit 2
fi
if [[ "$raw_path" == secret/data/* ]]; then
  api_path="$raw_path"
elif [[ "$raw_path" == secret/* ]]; then
  api_path="secret/data/${raw_path#secret/}"
else
  echo "Invalid BAO_PROXMOX_SECRET_PATH: must start with 'secret/'." >&2
  exit 2
fi

curl_base_args=(-fsS --max-time 10 --proto '=https' --max-redirs 0)
if [[ -n "${BAO_CACERT:-}" ]]; then
  if [[ ! -f "$BAO_CACERT" ]]; then
    echo "BAO_CACERT file not found: ${BAO_CACERT}" >&2
    exit 2
  fi
  curl_base_args+=(--cacert "$BAO_CACERT")
fi
if [[ -n "${BAO_NAMESPACE:-}" ]]; then
  curl_base_args+=(-H "X-Vault-Namespace: ${BAO_NAMESPACE}")
fi

client_token=""
revoke_token() {
  if [[ -n "$client_token" ]]; then
    # INVARIANT: Pass X-Vault-Token via curl --config stdin so it never appears in process argv.
    printf 'header = "X-Vault-Token: %s"\n' "$client_token" \
      | curl "${curl_base_args[@]}" -X POST "${BAO_ADDR}/v1/auth/token/revoke-self" --config - >/dev/null 2>&1 || true
    client_token=""
  fi
}
trap revoke_token EXIT

login_payload=$(jq -nc --arg role_id "$BAO_ROLE_ID" --arg secret_id "$BAO_SECRET_ID" \
  '{role_id: $role_id, secret_id: $secret_id}')

# INVARIANT: Feed JSON body via stdin so BAO_SECRET_ID never appears in process argv.
login_resp=$(printf '%s' "$login_payload" \
  | curl "${curl_base_args[@]}" \
    -X POST \
    -H "Content-Type: application/json" \
    --data-binary @- \
    "${BAO_ADDR}/v1/auth/approle/login") || {
  echo "OpenBao AppRole login failed against ${BAO_ADDR}." >&2
  exit 1
}
unset login_payload

client_token=$(printf '%s' "$login_resp" | jq -er '.auth.client_token // empty') || {
  echo "OpenBao AppRole login response did not contain auth.client_token." >&2
  exit 1
}
unset login_resp

secret_resp=$(printf 'header = "X-Vault-Token: %s"\n' "$client_token" \
  | curl "${curl_base_args[@]}" \
    --config - \
    "${BAO_ADDR}/v1/${api_path}") || {
  echo "Failed to read OpenBao secret at '${api_path}'." >&2
  exit 1
}

endpoint=$(printf '%s' "$secret_resp" | jq -er '.data.data.endpoint // empty') || {
  echo "OpenBao secret '${api_path}' is missing 'endpoint'." >&2
  exit 1
}
api_token=$(printf '%s' "$secret_resp" | jq -er '.data.data.api_token // empty') || {
  echo "OpenBao secret '${api_path}' is missing 'api_token'." >&2
  exit 1
}
unset secret_resp

# INVARIANT: Strip OpenBao AppRole credentials from the child process environment;
# expose only Proxmox VE credentials to OpenTofu for the lifetime of this invocation.
env -u BAO_ROLE_ID -u BAO_SECRET_ID \
  PROXMOX_VE_ENDPOINT="$endpoint" \
  PROXMOX_VE_API_TOKEN="$api_token" \
  tofu "$@"
