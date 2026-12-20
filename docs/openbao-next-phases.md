# OpenBao Integration — Next Phases Design

This document captures the proposed architecture for follow-on OpenBao phases beyond the current in-memory AppRole integration (`openbao.py` + `tofu-with-bao.sh`).

## Phase 2: SSH Secrets Engine (Ephemeral CA for `ai-agent`)

**Status:** Implemented in `openbao.py`, `ssh.py`, `deploy/install-remote.sh` (`--ca-pubkey`), and `iac/proxmox/` (`mcp_ssh_ca_public_key`). Opt-in via `INFRA_AGENT_SSH_CA_ROLE`.

**Goal:** Replace static long-lived `ai-agent` SSH private keys on the MCP host with short-lived OpenBao-signed SSH user certificates (`TTL 5m..15m`).

### Admin Setup Runbook (OpenBao)

```bash
# 1. Enable SSH secrets engine and generate an internal ED25519 CA
bao secrets enable -path=ssh-client-signer ssh
bao write ssh-client-signer/config/ca generate_signing_key=true

# 2. Export CA public key (non-secret) for VMs and iac/proxmox/terraform.tfvars
bao read -field=public_key ssh-client-signer/config/ca > openbao_user_ca.pub

# 3. Create least-privilege signing role for ai-agent only
bao write ssh-client-signer/roles/infra-agent-mcp -<<'EOF'
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users": "ai-agent",
  "default_user": "ai-agent",
  "ttl": "5m",
  "max_ttl": "15m",
  "allowed_extensions": "",
  "default_critical_options": {
    "force-command": "sudo -n /usr/local/bin/infra-agent-ctl"
  }
}
EOF

# 4. Append signing permission to the infra-mcp policy (never grant reading KV break-glass keys)
# path "ssh-client-signer/sign/infra-agent-mcp" {
#   capabilities = ["update"]
# }
```

### Proposed Architecture

1. **OpenBao configuration:**
   - Enable `ssh-client-signer/` (`ssh` secrets engine) and generate an internal ED25519 CA (`generate_signing_key=true`).
   - Create role `infra-agent-mcp`:
     - `key_type`: `ca`
     - `allow_user_certificates`: `true`
     - `allowed_users`: `ai-agent`
     - `default_user`: `ai-agent`
     - `ttl`: `5m`, `max_ttl`: `15m`
     - `allowed_extensions`: `""` (empty — **omit** `permit-pty`, `permit-port-forwarding`, `permit-X11-forwarding`, `permit-agent-forwarding` at the certificate layer as defense-in-depth alongside `ForceCommand`)
     - `default_critical_options`: `{"force-command": "sudo -n /usr/local/bin/infra-agent-ctl"}`
   - Grant `infra-mcp` policy `update` on `ssh-client-signer/sign/infra-agent-mcp`.

2. **Target VM configuration (`deploy/install-remote.sh`):**
   - Install OpenBao CA public key at `/etc/ssh/openbao_user_ca.pub` (`0644`).
   - Configure `sshd_config.d/90-openbao-ca.conf`:
     ```text
     TrustedUserCAKeys /etc/ssh/openbao_user_ca.pub
     AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
     ```
   - Restrict `/etc/ssh/auth_principals/ai-agent` to `ai-agent` so no other principal can authenticate to the account.
   - Keep `ForceCommand` / `critical_options.force-command` intact; static `authorized_keys` can be retired after staged verification.

3. **MCP host transport (`src/infra_agent_mcp/ssh.py`):**
   - Generate an ephemeral ED25519 keypair in memory/tmpfs (`0700` dir) per session or per TTL window.
   - Sign public key via `POST /v1/ssh-client-signer/sign/infra-agent-mcp`.
   - Pass `-i <key>` and `-o CertificateFile=<cert>` to `ssh`; wipe key/cert on expiry or shutdown.

### Security Benefits & Rollout Constraints

- Zero standing SSH private keys with access to managed VMs.
- Even if a certificate leaks, it expires in `<= 15m` and cannot open a PTY, forward ports, or bypass `infra-agent-ctl`.
- Keep one break-glass operator account outside the CA trust path during initial rollout.

## Phase 3: Scoped `git-credential-helper` for Agents Needing `push`

**Goal:** Enable designated agent workflows that legitimately need `git push` (without granting push rights to `infra-agent-mcp`'s default `secret/infra/github/ro` token).

### Proposed Architecture

1. **Separate OpenBao path & AppRole:**
   - Store a fine-grained GitHub App installation token (or short-TTL minted token broker) separate from `secret/infra/github/ro`, e.g. `secret/infra/github/push/<repo-scope>`.
   - Create dedicated policy/AppRole (e.g. `agent-git-push`) restricted to specific repo paths and short TTL (`15m`). Do **not** expand `infra-mcp`'s read policy to push tokens.

2. **Helper CLI (`infra-agent-git-credential`):**
   - Implements the standard `git credential` protocol (`get` only; `store`/`erase` are no-ops).
   - Validates `protocol=https` and `host=github.com` (refuses all other hosts so tokens are never sent elsewhere).
   - Checks `path` against an explicit local allowlist of repositories (`owner/repo`).
   - Authenticates to OpenBao via AppRole in memory, caches token briefly (or revokes immediately), and prints:
     ```text
     protocol=https
     host=github.com
     username=x-access-token
     password=<short-lived-token>
     ```
   - Never writes tokens to `~/.git-credentials`, `.git/config`, disk caches, or stderr logs.

3. **Future hardening option (GitHub App token broker):**
   - Instead of static PATs in KV v2, store only the GitHub App private key inside OpenBao (or use Transit signing for the App JWT) and mint 1-hour installation tokens scoped to `{repository, permissions: {contents: write, pull_requests: write}}`.
