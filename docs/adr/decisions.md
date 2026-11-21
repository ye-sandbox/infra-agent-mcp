---
author_type: human
author: Architecture Team
reviewed_by: Human Lead
date: 2026-11-21
status: accepted
type: architectural-decision-log
---

# Architectural Decisions Log

> **Progressive Disclosure:** Historical and cumulative decisions live here so AI agents do not load them into working context on every interaction.
> Active runtime contracts stay in [`.agent/NOTES.md`](../../.agent/NOTES.md).

---

## How to Record Architectural Decisions

1. When a substantive design decision or trade-off is approved, append it here chronologically.
2. Maintain decisions compact and falsifiable using the canonical schema below.
3. If an extraordinary architectural decision requires a massive specification or complex C4 diagrams, create an attachment at `docs/adr/ADR-XXX-<name>.md` and link it directly from the entry here.
4. In `.agent/NOTES.md`, maintain only **Active Contracts** and link to this file for background rationale.

---

## Cumulative Decisions

### [2026-11-21] Dual-Layer Enforcement (Local MCP Policy + Remote SSH ForceCommand)

- **Context:** AI agents need to inspect and operate Linux/Docker hosts without receiving general-purpose shell access or exposing host credentials.
- **Decision:** Enforce allowlists, risk tiers (`operational`, `critical`, `sensitive`), secret redaction, and output truncation locally in `infra_agent_mcp.policy` / `server.py`, and enforce a second independent boundary remotely via SSH `ForceCommand` in `remote/infra-agent-ctl` (strict identifier validation, `/etc/infra-agent-ctl/stacks.conf`, optional `/etc/infra-agent-ctl/mode` `readonly`, and `syslog` auditing).
- **Alternatives Considered:** Executing raw SSH commands from the MCP server with prompt-only guardrails (rejected: high blast radius on prompt injection or agent mistake).
- **Consequences:** Both layers must keep identifier validation (`_IDENT_RE` / `validate_ident`) and subcommand names synchronized.
