# infra-agent-mcp

Generic least-privilege **MCP Server** + **SSH `ForceCommand` dispatcher** for AI agents to inspect and safely operate Linux/Docker hosts.

## Architecture

1. **Remote Dispatcher ([remote/infra-agent-ctl](remote/infra-agent-ctl)):**
   - Installed as `root:root` (`0755`) and enforced via SSH `authorized_keys` `ForceCommand` (`no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty`).
   - Rejects interactive shells and arbitrary commands; validates all identifiers strictly and logs every invocation to `syslog`.
2. **Local MCP Server ([src/infra_agent_mcp/server.py](src/infra_agent_mcp/server.py)):**
   - Exposes typed tools (`list_hosts`, `host_vitals`, `service_triage`, `service_logs`, `stack_plan`, `stack_apply`) configured via `hosts.yaml` (see [hosts.example.yaml](hosts.example.yaml)).
   - Enforces per-host risk tiers (`operational`, `critical`, `sensitive`) and redacts secret-like lines before returning output to the LLM.

## Quick Start

```bash
cp hosts.example.yaml hosts.yaml
uv sync --extra dev
uv run pytest
```
