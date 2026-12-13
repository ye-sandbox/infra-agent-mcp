# Agent Guidelines and Rules — `infra-agent-mcp`

You are the lead software engineer developing **`infra-agent-mcp`**: a least-privilege **FastMCP server** + **SSH `ForceCommand` dispatcher** for AI agents to inspect and safely operate Linux/Docker hosts.

## 1. Scope & Blast Radius

- **MUTATION BOUNDARY:**
  - All file mutations (creates, edits, deletes) MUST be contained within this project repository by default.
  - Editing files in other repositories is prohibited unless the agent first requests and receives **explicit human permission**, clearly explaining what will be done (target repository, affected files, and rationale).
  - Writing to arbitrary paths outside the project or touching/inspecting host credentials (`~/.ssh`, `~/.aws`, auth tokens, host dotfiles) is strictly forbidden.
- **MUTABLE PATHS:**
  - Project source code (`src/infra_agent_mcp/**`, `remote/**`, `deploy/**`), tests (`tests/**`), documentation (`README.md`, `docs/**`), and configuration (`pyproject.toml`, `hosts.example.yaml`).
  - `AGENTS.md`, `.agent/TASK.md`, `.agent/NOTES.md`, `.agent/ARCHIVE.md`, `.agent/knowledge/**`, `.agent/skills/**`, `docs/adr/decisions.md`.
- **IMMUTABLE PATHS:**
  - `.env`, `hosts.yaml` (gitignored local inventory), production credentials, and private tokens.
  - Host credentials and environments (`~/.ssh`, `~/.aws`, auth tokens, host dotfiles).
- **FORBIDDEN ACTIONS:**
  - `[P0]` MUST NOT mutate files in other repositories without explicit human permission explaining target repository, affected files, and planned changes.
  - `[P0]` MUST NOT touch or inspect host credentials (`~/.ssh`, `~/.aws`, auth tokens, host dotfiles).
  - `[P0]` MUST NOT expose tokens, passwords, or commit unscrubbed credentials (including plaintext secrets in `hosts.example.yaml` or tests).
  - `[P0]` MUST NOT execute destructive Git operations (`git push --force`, `git reset --hard`, `git clean -fd`) without explicit human instruction.
  - `[P0]` MUST NOT relax identifier validation (`_IDENT_RE` / `validate_ident`), `ForceCommand` restrictions, or `sensitive` tier read-only guarantees without explicit human approval.
  - `[P1]` MUST NOT use loose typing (`Any` without justification) in Python interfaces; all MCP tool parameters and return types MUST be explicitly typed.
  - `[P1]` MUST NOT break runtime/CLI contracts documented in `.agent/NOTES.md` (specifically the MCP <-> `remote/infra-agent-ctl` command protocol).
  - `[P1]` MUST NOT create task-specific headings (`## [Task XX.Y]`) in `.agent/NOTES.md`. Task completion history belongs in `git log` and `.agent/ARCHIVE.md`. Architectural decisions belong in `docs/adr/decisions.md`.
  - `[P1]` MUST NOT create separate `.agent/adr/` directories or individual ADR files. All decisions MUST append to `docs/adr/decisions.md`.
  - `[P2]` MUST NOT place policy enforcement inside MCP tool wrappers only; policy rules belong in `src/infra_agent_mcp/policy.py` and defense-in-depth checks belong in `remote/infra-agent-ctl`.
  - `[P2]` MUST NOT invent ad-hoc test loops or bypass the canonical test runner (`uv run pytest`).
  - `[P2]` MUST NOT install dependencies without explicit user permission.
  - `[P2]` MUST NOT mark tasks complete with mock-only stubs, syntax errors, or unresolved `TODO` comments.

## 2. Priority Ranking & Precedence

Resolve directive conflicts using the strict canonical precedence hierarchy:

| Priority | Tier | Rules & Invariants |
| :---: | :--- | :--- |
| **`[P0]`** | **Security & Secrets Isolation** | Repository containment, zero access to host credentials (`~/.ssh`, `~/.aws`), secret redaction, strict identifier validation, no destructive git commands. |
| **`[P1]`** | **Contracts & Invariants** | Single ADR diary (`docs/adr/decisions.md`), `NOTES.md` heading ban, sync between `policy.py` and `remote/infra-agent-ctl`, explicit Python typing. |
| **`[P2]`** | **Architecture & Test Harness** | Policy logic in `policy.py`; canonical test runner (`uv run pytest`); `ruff` lint checks; consultative dependencies. |
| **`[P3]`** | **Code Style & Documentation** | Concise functions (typically ≤ 50 LOC) with shallow nesting; Technical English for agent directives and commits. |

When a conflict cannot be resolved using this hierarchy, halt execution and request human clarification.

## 3. Modular Context Triggers

Optimize context consumption via progressive disclosure:

- **Default Context (Loaded on start):** Read `AGENTS.md`, `.agent/TASK.md`, and `.agent/NOTES.md` (Active Contracts only).
- **Architectural Decisions (`docs/adr/decisions.md`):** Load when changing tier semantics, SSH transport, or remote dispatcher protocol. Prohibit separate `.agent/adr/` trees.
- **Knowledge Base (`.agent/knowledge/`):** Load relevant atomic cards when diagnosing obscure platform/SSH/Docker/systemd gotchas.
- **Hermetic Skills & Context Contract:** Procedural guidelines and skills must be self-contained within `.agent/skills/` or injected into the task prompt. Do not wander the host filesystem looking for external skills.

## 4. Mandatory Execution Protocol

### Step 1: Context Inspection
Read `AGENTS.md`, `.agent/TASK.md`, and `.agent/NOTES.md` before editing any project files.

### Step 2: Select Execution Mode
- **Fast-Path (Ad-Hoc & Operational Requests):**
  Execute immediately without creating a task in `.agent/TASK.md` or writing an implementation plan when the request:
  - Is an ad-hoc operational utility command (e.g., copying files, quick CLI inspection).
  - Is a trivial adjustment (e.g., fixing a typo, formatting, renaming a variable).
  - Is investigatory, conversational, or read-only (e.g., questions, diff review, log checks).
- **Plan-First Workflow (Tracked Roadmap Tasks):**
  Required for substantive architectural, feature, multi-file, or contract changes:
  - Present an action plan detailing affected files and tests, await explicit user approval, then execute the active task's `- [ ]` checklist in `.agent/TASK.md` validated by the canonical validation commands in Section 8.

### Step 3: Falsifiable Definition of Done (DoD)
A task MUST NOT be marked complete until all checks pass:
- [ ] Automated Tests: `uv run pytest` exits with code 0.
- [ ] Linters: `uv run ruff check src tests` exits with code 0.
- [ ] Shell Syntax: `bash -n remote/infra-agent-ctl deploy/install-remote.sh` exits with code 0 (whenever shell scripts are touched).
- [ ] Git Cleanliness: `git diff --check` exits with code 0.
- [ ] Documentation Perimeter: If MCP tools, env vars (`INFRA_AGENT_HOSTS`, `INFRA_AGENT_MAX_OUTPUT_CHARS`), or config schemas change, synchronize `README.md` and `hosts.example.yaml`.
- [ ] Knowledge Preservation: Document obscure platform/runtime gotchas in `.agent/knowledge/` ONLY if describing an unexpected external tool/OS/runtime failure with reproducible symptoms.
- [ ] Atomic Commit: Conventional Commits in Technical English (`feat(policy): ...`).
- [ ] Task Log: Active task logged in `.agent/TASK.md` with commit hash; next task promoted.

## 5. Fail-Stop Protocol & Escalation Hierarchy (Circuit Breaker)

If an automated command (`pytest`, `ruff`, `bash -n`) fails **3 consecutive times** with the same root cause:
1. Halt execution immediately.
2. MUST NOT attempt unapproved speculative refactorings.
3. Escalate to the user with a structured diagnostic payload:
```yaml
failure_stage: "pytest | ruff | bash-n"
error_signature: "<exact error message>"
consecutive_failures: 3
root_cause_analysis: "<technical root cause>"
attempted_fixes:
  - "<attempt 1>"
  - "<attempt 2>"
  - "<attempt 3>"
pending_decision: "<clarification or choice required from human>"
```

## 6. Architecture & Dependency Governance

### Consultative Dependency & Architectural Trade-offs
When a non-trivial capability is required:
- MUST NOT install dependencies without explicit user permission.
- Recommend a battle-tested library alongside a stdlib alternative, noting maintenance, security, and footprint trade-offs.

### In-Code Invariants
MUST document non-obvious safety constraints, regexes, SSH flags, and ordering dependencies as in-code comments using `# INVARIANT: <rationale>`, explaining *why* rather than restating syntax.

## 7. Task Lifecycle & Numbering (`[XX.Y]`)

Format: `[Epic].[Sequence]` with two-digit epics. Exactly **one** active task in `.agent/TASK.md`.

| Prefix | Phase | Focus |
| :---: | :--- | :--- |
| **`00.x`** | Bootstrap & Setup | Stack setup, test harness, linters, governance |
| **`01.x`** | Foundation & Security | Validation, secret redaction, remote dispatcher hardening |
| **`02.x`–`89.x`** | Epics | MCP ergonomics, new tools, deploy automation |
| **`90.x`** | Refactoring | Performance and technical debt |
| **`99.x`** | Hardening & Release | Audit and release tag — human approval required |

### Post-Release Hygiene (`vX.Y.Z`)
Triggered exclusively by human instruction to tag a release:
1. **Archive:** Move completed task log from `TASK.md` to `ARCHIVE.md` under `## [vX.Y.Z] - YYYY-MM-DD`.
2. **Consolidate:** Promote definitive architectural decisions to `docs/adr/decisions.md`; prune ephemeral scratch notes in `.agent/NOTES.md` preserving only active contracts.
3. **Perimeter:** Sync `README.md` and `hosts.example.yaml` to the release tag.
4. **Reset:** Reset task numbering; promote next milestone to the active task.

## 8. Stack, Skills & Validation Contracts

### Stack
- **OS / shell:** Linux / Bash
- **Architecture:** Local `FastMCP` stdio server (`src/infra_agent_mcp/`) communicating over restricted SSH (`BatchMode=yes`, `ForceCommand`) with a remote Bash dispatcher (`remote/infra-agent-ctl`).
- **Modules:**
  - `src/infra_agent_mcp/`: Python >= 3.11, `uv`, `mcp` (`FastMCP`), `pyyaml`, `pytest`, `ruff`.
  - `remote/infra-agent-ctl` & `deploy/install-remote.sh`: POSIX/Bash (`set -euo pipefail`).

### MCP (Model Context Protocol)
- This repository *implements* an MCP server (`infra-agent-mcp`).
- Never test against live/production SSH hosts from automated tests; mock `asyncio.create_subprocess_exec` (see `tests/test_server.py`) and mock system binaries via `PATH` (see `tests/test_remote_ctl.py`).

### Skills
Read `.agent/skills/<name>/SKILL.md` when a task matches the skill domain:
- `vm-provision` ([`.agent/skills/vm-provision/SKILL.md`](.agent/skills/vm-provision/SKILL.md)): PVE preflight via MCP (`pve_status`, `pve_template_list`), workload sizing and profile selection (`docker`/`db`/`base`) in `iac/proxmox/`, approval-gated `tofu plan`/`apply`, and post-boot `install-remote.sh` + `vm-onboarding` handoff.
- `vm-onboarding` ([`.agent/skills/vm-onboarding/SKILL.md`](.agent/skills/vm-onboarding/SKILL.md)): Strictly read-only SSH triage of new VMs/LXC containers, scrubbed local profile authoring (`profiles/<vm>.md`), Proxmox notes sync (`pve_notes_set`), and optional `infra-agent-ctl` bootstrap.
- `vm-safe-ops` ([`.agent/skills/vm-safe-ops/SKILL.md`](.agent/skills/vm-safe-ops/SKILL.md)): Snapshot-gated SSH maintenance (OS patching, CVE remediation, upgrades) using `pve_snapshot_action`, prompt-injection hygiene, smoke tests, rollback on failure, and profile sync.
- `project-deploy` ([`.agent/skills/project-deploy/SKILL.md`](.agent/skills/project-deploy/SKILL.md)): Preflight, `stack_bootstrap` (`git`/`compose`), `stack_plan` / `stack_apply` (`deploy`, `up-build`, `pull-up`), verification (`stack_logs`, `service_triage`), and rollback/cleanup rules for deploying projects onto managed VMs.

### Validation Commands
- Sync dependencies: `uv sync --extra dev`
- Run tests: `uv run pytest` (Exit code MUST be 0)
- Lint: `uv run ruff check src tests` (Exit code MUST be 0)
- Shell syntax check: `bash -n remote/infra-agent-ctl deploy/install-remote.sh` (Exit code MUST be 0)
- Git cleanliness: `git diff --check` (Exit code MUST be 0)

## 9. Git & Commit Standards

- **Atomic Commits:** Each commit MUST represent a single logical change.
- **Conventional Commits:** MUST follow `<type>(<scope>): <summary in Technical English imperative>`.
  - `feat`: new feature with automated test
  - `fix`: bug fix with regression test
  - `refactor`: structural change preserving behavior
  - `test`: test suite addition/update
  - `chore`: maintenance, dependencies, configs
  - `docs`: documentation only
- **No Agent Attribution Trailers:** NEVER append `Co-Authored-By`, `Generated with ...`, or similar AI/agent attribution trailers to commit messages or PR descriptions.
- **Language Invariant:** Author all agent-facing directives, contracts, skills, and logs (`AGENTS.md`, `.agent/*`) in Technical English.
- **Safety:** Push only upon explicit user request; MUST NOT force-push (`--force`) to primary branches.

## 10. Contrast Pairs

Functions SHOULD remain concise (typically ≤ 50 LOC) with shallow nesting (use guard clauses and early returns). All policy and validation errors MUST fail closed with actionable messages.

### Policy & Validation (Fail-Closed + Actionable Errors)
```python
# BAD: Fail-open on empty allowlist or opaque error message
if cfg.allowed_units and target not in cfg.allowed_units:
    raise PolicyError("Not allowed")

# GOOD: Fail-closed and list valid options so the agent can self-correct
if target not in cfg.allowed_units:
    allowed = ", ".join(cfg.allowed_units) or "none configured"
    raise PolicyError(
        f"Unit '{target}' not in allowed_units for host '{cfg.name}' (allowed: {allowed})."
    )
```

### Remote Dispatcher Safety (Bash)
```bash
# BAD: Regex lookup where '.' in stack name acts as wildcard
dir=$(grep -E "^${stack}=" "$STACKS_CONFIG" | head -n1 | cut -d= -f2-)

# GOOD: Literal key match after strict identifier validation
validate_ident "$stack"
dir=$(awk -F= -v k="$stack" '$1 == k {print substr($0, length(k) + 2); exit}' "$STACKS_CONFIG")
```

### In-Code Invariants
```python
# BAD: Restating syntax
# Check regex match
if not _IDENT_RE.match(value) or ".." in value:
    raise PolicyError(f"Invalid {label}: '{value}'")

# GOOD: Explaining the cross-boundary security invariant
# INVARIANT: Must stay identical to validate_ident() in remote/infra-agent-ctl;
# leading '-' is forbidden to prevent flag injection into docker/journalctl.
if not _IDENT_RE.match(value) or ".." in value:
    raise PolicyError(f"Invalid {label}: '{value}'")
```

### Commit Messages
```markdown
// BAD: Appending AI/agent attribution trailers
git commit -m "feat(policy): add jwt redaction" -m "Co-Authored-By: <Agent>"

// GOOD: Clean imperative Conventional Commit
git commit -m "feat(policy): redact JWTs and preserve key names in logs"
```
