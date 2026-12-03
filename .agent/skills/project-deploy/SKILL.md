---
name: project-deploy
description: End-to-end workflow for lightweight agents to safely preflight, bootstrap, deploy, and verify Docker Compose projects onto target VMs using infra-agent-mcp.
---

# Skill: Project Deploy (`project-deploy`)

Use this playbook to deploy a new or updated Docker Compose project onto a managed Linux/Docker host using `infra-agent-mcp` without raw SSH access.

## Hard Guardrails

- `[P0]` **Zero secrets in payloads:** Never embed plaintext passwords, API keys, tokens, or `.env` secrets inside `compose_yaml`, `repo_url`, or chat. `stack_bootstrap` fails closed if `redact_secrets(compose_yaml) != compose_yaml`.
- `[P0]` **Respect host tiers & confirmations:**
  - `sensitive` hosts are strictly read-only (`stack_bootstrap`, `stack_apply`, `docker_prune` are denied).
  - `critical` hosts require explicit human confirmation (`confirm=True`) for every mutating call.
  - `stack_apply(..., action="down")` ALWAYS requires `confirm=True` on every tier (`operational` and `critical`).
- `[P0]` **Stay within allowlists:** Never attempt to bypass `allowed_stack_roots`, `allowed_repo_prefixes`, `allowed_stacks`, or remote `/etc/infra-agent-ctl/{roots,repos,stacks}.conf`. If a target root, repo prefix, or stack is not allowlisted, stop and ask the operator to update the config.

## Step 1: Preflight (`list_hosts`, `host_vitals`, `service_triage`)

1. Call `list_hosts()` to verify:
   - Target `<host>` exists, its `tier` (`operational` vs `critical`), and whether `stack` is already in `allowed_stacks`.
   - For new stacks, confirm `<root>` is in `allowed_stack_roots` and (if using `source="git"`) `<repo_url>` matches `allowed_repo_prefixes`.
2. Call `host_vitals(host=<host>)` to confirm sufficient free disk space (`df -h`), memory (`free -h`), and Docker disk usage before pulling or building images.
3. Call `service_triage(host=<host>)` to capture baseline health and confirm there are no pre-existing OOM kills, failed systemd units, or unhealthy/restarting containers.

## Step 2: Bootstrap New Stack (`stack_bootstrap`) — Skip if Already Registered

If `<stack>` is not yet registered in remote `stacks.conf`:

- **Git-backed project (`source="git"`):**
  ```text
  stack_bootstrap(
      host=<host>,
      root=<root>,
      stack=<stack>,
      source="git",
      repo_url=<repo_url>,
      confirm=<True on critical, False on operational>,
  )
  ```
  Clones `<repo_url>` into `<root_dir>/<stack>`, validates `docker compose config --quiet`, and registers `<stack>=<root_dir>/<stack>` in `stacks.conf` (`180s` timeout; rolls back directory and `stacks.conf` on failure).

- **Inline Compose project (`source="compose"`):**
  ```text
  stack_bootstrap(
      host=<host>,
      root=<root>,
      stack=<stack>,
      source="compose",
      compose_yaml=<yaml>,
      confirm=<True on critical, False on operational>,
  )
  ```
  Pipes `compose_yaml` (max `65536` UTF-8 bytes, secret-free) over SSH `stdin` to `<root_dir>/<stack>/docker-compose.yml`, validates with `docker compose config --quiet`, and registers `<stack>` in `stacks.conf` (`180s` timeout; rolls back on failure).

- **Post-bootstrap check:** If `<stack>` is not yet listed under `allowed_stacks` in local `hosts.yaml`, ask the operator to add `<stack>` to `allowed_stacks` before proceeding to Step 3.

## Step 3: Plan & Apply (`stack_plan`, `stack_apply`)

1. Always run `stack_plan(host=<host>, stack=<stack>)` first to inspect `git status -sb`, `docker compose config --quiet`, and current `docker compose ps` without mutating.
2. Choose the minimal `stack_apply` action:
   - **`deploy`** (git-backed repo with local build): runs `git pull --ff-only` -> `docker compose config --quiet` -> `docker compose up -d --build` -> `docker compose ps` (`180s` timeout).
   - **`up-build`** (local Dockerfile without git pull): runs `docker compose config --quiet` -> `docker compose up -d --build` -> `docker compose ps` (`180s` timeout).
   - **`pull-up`** (prebuilt registry images): runs `docker compose config --quiet` -> `docker compose pull` -> `docker compose up -d`.
3. Call `stack_apply(host=<host>, stack=<stack>, action=<action>, confirm=<True on critical, False on operational>)`.

## Step 4: Verify Deployment (`stack_plan`, `stack_logs`, `service_triage`)

1. Run `stack_plan(host=<host>, stack=<stack>)` to confirm all services are `Up` (and `healthy` if healthchecks are defined).
2. Run `stack_logs(host=<host>, stack=<stack>, lines=100)` to inspect startup logs for exceptions, bind errors, or crash loops (output is secret-redacted and tail-preserved).
3. Run `service_triage(host=<host>)` to confirm zero `restarting`/`exited`/`unhealthy` containers, zero failed systemd units, and zero new OOM kills.

## Step 5: Rollback & Cleanup Rules

- **On failure:**
  1. Do not run speculative retries in a loop. Capture `stack_logs(host=<host>, stack=<stack>, lines=200)` and `stack_plan(host=<host>, stack=<stack>)`.
  2. Never run `stack_apply(..., action="down", confirm=True)` without explicit human confirmation (`down` stops and removes containers, though it never passes `-v`/`--volumes`).
  3. Report the exact error and log tail to the operator; if a pre-change Proxmox snapshot exists, coordinate rollback via `vm-safe-ops` (`pve_snapshot_action`).
- **Optional disk cleanup:** If `host_vitals` shows high Docker build cache or dangling image usage after repeated builds, run `docker_prune(host=<host>, confirm=<True on critical, False on operational>)` (prunes dangling images and build cache only; never volumes, networks, or running containers).
