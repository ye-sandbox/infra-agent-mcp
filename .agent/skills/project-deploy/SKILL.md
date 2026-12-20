---
name: project-deploy
description: End-to-end workflow for lightweight agents to safely preflight, bootstrap, deploy, and verify Docker Compose projects onto target VMs using infra-agent-mcp.
---

# Skill: Project Deploy (`project-deploy`)

Use this playbook to deploy a new or updated Docker Compose project onto a managed Linux/Docker host using `infra-agent-mcp` without raw SSH access.

## Hard Guardrails

- `[P0]` **Zero secrets in payloads:** Never embed plaintext passwords, API keys, tokens, or `.env` secrets inside `compose_yaml`, `repo_url`, or chat. `stack_bootstrap` fails closed if `redact_secrets(compose_yaml) != compose_yaml`, and `_validate_repo_url` fails closed on embedded URL credentials or tokens.
- `[P0]` **Zero Git keys on VMs by default:** Prefer `stack_bootstrap(source="bundle")` and `stack_sync` (which use the workstation's local credentials via a `stdin`-piped git bundle) or GHCR prebuilt images (`source="compose"` + `pull-up`). Never ask to store personal SSH keys or PATs on remote VMs.
- `[P0]` **Respect host tiers & confirmations:**
  - `sensitive` hosts are strictly read-only (`stack_bootstrap`, `stack_sync`, `stack_apply`, `docker_prune` are denied).
  - `critical` hosts require explicit human confirmation (`confirm=True`) for every mutating call.
  - `stack_apply(..., action="down")` ALWAYS requires `confirm=True` on every tier (`operational` and `critical`).
- `[P0]` **Stay within allowlists:** Never attempt to bypass `allowed_stack_roots`, `allowed_repo_prefixes`, `stack_repos`, `allowed_stacks`, or remote `/etc/infra-agent-ctl/{roots,repos,stacks}.conf`. If a target root, repo prefix, or stack is not allowlisted, stop and ask the operator to update the config.

## Standardized Deployment Workflows

Choose the workflow that matches how the project is built:

1. **Zero-Key-on-VM Local Bundle (default for VM-built repos without GHCR):**
   `stack_bootstrap(source="bundle")` -> `stack_updates()` -> `stack_plan()` -> `stack_sync(host, stack, branch="main", build=True)`.
2. **GHCR / Registry (projects with prebuilt CI images):**
   `stack_bootstrap(source="compose")` -> `stack_updates(check_registry=True)` -> `stack_plan()` -> `stack_apply(action="pull-up")`.
3. **Legacy VM Deploy Key (only when the VM already holds `/etc/infra-agent-ctl/git_deploy_key`):**
   `stack_bootstrap(source="git")` -> `stack_plan()` -> `stack_apply(action="deploy")`.

## Step 1: Preflight (`list_hosts`, `host_vitals`, `service_triage`)

1. Call `list_hosts()` to verify:
   - Target `<host>` exists, its `tier` (`operational` vs `critical`), and whether `<stack>` is already in `allowed_stacks` (and `stack_repos` if configured).
   - For new stacks, confirm `<root>` is in `allowed_stack_roots` and (if using `source="bundle"` or `source="git"`) `<repo_url>` matches `allowed_repo_prefixes`.
2. Call `host_vitals(host=<host>)` to confirm sufficient free disk space (`df -h`), memory (`free -h`), and Docker disk usage before pulling or building images.
3. Call `service_triage(host=<host>)` to capture baseline health and confirm there are no pre-existing OOM kills, failed systemd units, or unhealthy/restarting containers.

## Step 2: Bootstrap New Stack (`stack_bootstrap`) — Skip if Already Registered

If `<stack>` is not yet registered in remote `stacks.conf`:

- **Zero-key local bundle (`source="bundle"`, default for VM-built repos):**
  ```text
  stack_bootstrap(
      host=<host>,
      root=<root>,
      stack=<stack>,
      source="bundle",
      repo_url=<repo_url>,
      branch="main",
      confirm=<True on critical, False on operational>,
  )
  ```
  Clones `<repo_url>` locally with workstation credentials into a single-branch `git bundle` (max 50 MiB), pipes it over SSH `stdin`, verifies and clones into `<root_dir>/<stack>`, sets `origin` to `<repo_url>`, validates `docker compose config --quiet`, and registers `<stack>=<root_dir>/<stack>` in `stacks.conf` (`180s` timeout; rolls back on failure).

- **Inline Compose project (`source="compose"`, default for GHCR/prebuilt images):**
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

- **Legacy VM-side git clone (`source="git"`):**
  Use only when the target VM already has read access (public repo or `/etc/infra-agent-ctl/git_deploy_key`). Same parameters as `bundle` (without piping over `stdin`).

- **Post-bootstrap check:** If `<stack>` is not yet listed under `allowed_stacks` (and `stack_repos` for bundle sync) in local `hosts.yaml`, ask the operator to update `hosts.yaml` before proceeding to Step 3.

## Step 3: Check Updates, Plan & Apply (`stack_updates`, `stack_plan`, `stack_sync`, `stack_apply`)

1. Run `stack_updates(host=<host>, check_registry=<True for GHCR>)` to inspect git/image drift (`hosts.yaml` `stack_repos` resolves `no-auth(<sha>)` rows locally) and `stack_plan(host=<host>, stack=<stack>)` to inspect `git status -sb`, `docker compose config --quiet`, and `docker compose ps` without mutating.
2. Choose the minimal update action (inspect `git diff --stat` and pass `services=["<svc>", ...]` whenever only specific services in a multi-service stack changed so unrelated services are not rebuilt or restarted):
   - **`stack_sync(host=<host>, stack=<stack>, branch="main", repo_url=<optional if in stack_repos>, build=True, services=<optional list>, async_job=<True for heavy builds>, confirm=...)`** (Zero-key bundle workflow): packages local repo into a `git bundle`, verifies and fast-forwards on the VM (`merge --ff-only`), validates `docker compose config --quiet`, and runs `docker compose build [services...]` -> `docker compose up -d --no-build [services...]` -> `ps` (`180s` timeout sync; or detached job when `async_job=True`). Do not pass `services` with `build=False`.
   - **`stack_apply(..., action="pull-up", services=<optional list>)`** (GHCR / prebuilt registry images): runs `docker compose config --quiet` -> `docker compose pull [services...]` -> `docker compose up -d [services...]`.
   - **`stack_apply(..., action="up-build", services=<optional list>, async_job=<True for heavy builds>)`** (local Dockerfile changes without git sync): runs `docker compose config --quiet` -> `docker compose build [services...]` -> `docker compose up -d --no-build [services...]` -> `docker compose ps`.
   - **`stack_apply(..., action="deploy", services=<optional list>, async_job=<True for heavy builds>)`** (legacy VM deploy-key repo): runs `git pull --ff-only` -> `docker compose config --quiet` -> `docker compose build [services...]` -> `docker compose up -d --no-build [services...]` -> `docker compose ps`.
   - **Long builds (`async_job=True`):** For heavy/multi-minute builds (e.g. Chromium, Playwright, large frontend bundles), pass `async_job=True` (without `verify=True`) and poll `stack_job_status(host=<host>, job_id=<id>, lines=80)` until `STATUS=succeeded` or `failed` instead of risking an MCP timeout or polling via `host_exec`.
   - **Scope rules:** Omit `services` when shared configs/base images/multiple unknown services changed, or with `action="down"` (`docker compose down` applies to the whole stack). Note that Compose still ensures `depends_on` services are running, and `verify=True` (sync mode only) checks the whole stack for regressions.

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
