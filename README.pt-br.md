# infra-agent-mcp

**Servidor FastMCP** e **dispatcher SSH `ForceCommand`** com privilégio mínimo para que agentes de IA inspecionem e operem hosts Linux e Docker com segurança.

**[English](README.md)** | **[Português (Brasil)](README.pt-br.md)**

![Python 3.11+](https://img.shields.io/badge/python-%3E%3D3.11-blue)
![FastMCP](https://img.shields.io/badge/MCP-FastMCP-black)
![Ruff](https://img.shields.io/badge/lint-ruff-261230)

---

## Visão Geral

`infra-agent-mcp` desacopla chamadas de ferramentas de agentes de IA do acesso shell remoto usando uma fronteira de segurança em duas camadas: um servidor **FastMCP** local via stdio ([`src/infra_agent_mcp/server.py`](src/infra_agent_mcp/server.py)) que aplica políticas por tier e redige segredos, pareado com um dispatcher Bash remoto ([`remote/infra-agent-ctl`](remote/infra-agent-ctl)) fixado via SSH `ForceCommand`.

- **Enforcement fail-closed:** Todos os hosts, stacks, units systemd e ações são validados contra [`hosts.example.yaml`](hosts.example.yaml) / `hosts.yaml` em [`src/infra_agent_mcp/policy.py`](src/infra_agent_mcp/policy.py) antes de qualquer processo SSH ser iniciado.
- **Validação de identificadores entre fronteiras:** Tanto o Python local quanto o Bash remoto impõem `^[a-zA-Z0-9][a-zA-Z0-9._-]*$` (e rejeitam `..`) para impedir injeção de shell e de flags de CLI.
- **Proteção de contexto e segredos:** Consultas de log são limitadas (`1..500` linhas), saídas remotas passam por redação de segredos via regex (preservando os nomes das chaves) e respostas são truncadas em `32000` caracteres por padrão (`INFRA_AGENT_MAX_OUTPUT_CHARS`).
- **Defesa em profundidade remota:** `infra-agent-ctl` rejeita shells interativos, registra toda invocação no `syslog`, resolve stacks via busca literal com `awk` em `/etc/infra-agent-ctl/stacks.conf` e suporta `/etc/infra-agent-ctl/mode` (`readonly`).

## Arquitetura

```mermaid
flowchart LR
    Agent["Cliente MCP / Agente de IA"] -->|"stdio (FastMCP)"| Server["infra-agent-mcp (server.py)"]
    Server -->|"Valida tier e allowlists"| Policy["Política e Redação (policy.py)"]
    Policy -->|"ssh -T BatchMode=yes (timeout 60s)"| SSH["OpenSSH ForceCommand"]
    SSH -->|"SSH_ORIGINAL_COMMAND"| Ctl["infra-agent-ctl (root)"]
    Ctl -->|"Lê allowlist / mode"| Conf["/etc/infra-agent-ctl/stacks.conf & mode"]
    Ctl -->|"Operações escopadas"| Host["Docker / systemd / journald"]
```

## Início Rápido

### Pré-requisitos

- Python `>= 3.11` e `uv`
- Cliente OpenSSH (`ssh`) com autenticação por chave configurada em `~/.ssh/config`
- Host Linux remoto com `sudo`, `docker` (com Compose v2) e `systemd` / `journalctl`

### Configuração local

```bash
cp hosts.example.yaml hosts.yaml
uv sync --extra dev
uv run pytest
```

### Configuração no host remoto

1. Instale o dispatcher e as allowlists/chave de deploy opcionais via SSH `stdin`:

```bash
deploy/install-remote.sh admin@host stacks.conf [vmids.conf] [--roots roots.conf] [--repos repos.conf] [--deploy-key deploy_key]
```

`/etc/infra-agent-ctl/stacks.conf` mapeia nomes de stack para diretórios absolutos do Compose (`nome=/caminho/absoluto`, um por linha):

```ini
my-app=/opt/stacks/my-app
monitoring=/opt/stacks/monitoring
```

Para `stack_bootstrap`, `--roots` envia `/etc/infra-agent-ctl/roots.conf` (`nome=/diretorio/pai/absoluto`, um por linha), `--repos` envia `/etc/infra-agent-ctl/repos.conf` (prefixos de `repo_url` permitidos, um por linha) e `--deploy-key` instala opcionalmente `/etc/infra-agent-ctl/git_deploy_key` (`0600` `root:root`) para o modo legado `stack_apply(action="deploy")` e `stack_bootstrap(source="git")`. No fluxo padrão sem chave na VM (`stack_bootstrap(source="bundle")` e `stack_sync`), nenhuma chave Git precisa ficar armazenada nas VMs.

2. Crie um usuário dedicado `ai-agent`, instale [`deploy/sudoers-ai-agent.example`](deploy/sudoers-ai-agent.example) em `/etc/sudoers.d/ai-agent` (preservando `SSH_ORIGINAL_COMMAND`) e restrinja `~ai-agent/.ssh/authorized_keys`:

```text
command="sudo -n /usr/local/bin/infra-agent-ctl",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA... mcp-agent
```

3. Opcional — ative o modo somente leitura no próprio host remoto (bloqueia `stack-apply`, `stack-sync`, `stack-bootstrap`, `unit-restart`, `docker-prune`, `pve-guest`, `pve-snapshot` e `pve-notes-set`):

```bash
echo readonly | sudo tee /etc/infra-agent-ctl/mode
```

## Configuração

### Variáveis de Ambiente

| Variável | Descrição | Padrão | Obrigatória |
|---|---|---|---|
| `INFRA_AGENT_HOSTS` | Caminho para o arquivo YAML de inventário e políticas de hosts | `hosts.yaml` | Não |
| `INFRA_AGENT_MODE` | Modo de operação global: `observer` (somente leitura), `supervised` (exige `confirm=True` em toda mutação), `standard` (padrão por tier), `autonomous` (auto-registra stacks após bootstrap preservando guardrails `[P0]`) | `standard` | Não |
| `INFRA_AGENT_MAX_OUTPUT_CHARS` | Limite máximo de caracteres retornados por comando remoto antes do truncamento | `32000` | Não |

### Inventário de Hosts (`hosts.yaml`)

Veja [`hosts.example.yaml`](hosts.example.yaml) para um template completo. Cada entrada sob `hosts:` aceita:

| Campo | Descrição | Padrão |
|---|---|---|
| `ssh_host` | Alias SSH definido em `~/.ssh/config` (`BatchMode=yes` obrigatório) | *(obrigatório)* |
| `tier` | Tier de risco: `operational`, `critical` ou `sensitive` | `sensitive` |
| `allowed_stacks` | Lista de stacks Compose permitidas para `stack_plan`, `stack_updates`, `stack_logs`, `stack_sync`, `stack_apply` | `[]` |
| `allowed_stack_roots` | Lista de raízes nomeadas de stack permitidas para `stack_bootstrap`; também devem existir em `/etc/infra-agent-ctl/roots.conf` (recusado em hosts `sensitive`) | `[]` |
| `allowed_repo_prefixes` | Lista de prefixos de URL Git permitidos para `stack_bootstrap(source="git"\|"bundle")` e `stack_sync`; em `source="git"` também devem corresponder a `/etc/infra-agent-ctl/repos.conf` (recusado em hosts `sensitive`) | `[]` |
| `stack_repos` | Mapeamento opcional `stack -> repo_url` (validado contra `allowed_stacks` e `allowed_repo_prefixes`; recusado em hosts `sensitive`) usado como padrão em `stack_sync` e resolução local em `stack_updates` | `{}` |
| `allowed_units` | Lista de units systemd permitidas para `service_logs` (`source="journal"`) | `[]` |
| `allowed_containers` | Lista de containers Docker permitidos para `service_logs` (`[]` = qualquer container) | `[]` |
| `allowed_vmids` | VMIDs Proxmox (100..999999999) permitidos para `pve_guest_action`, `pve_snapshot_action` e `pve_notes_set`; também devem constar em `/etc/infra-agent-ctl/vmids.conf` (recusado em hosts `sensitive`) | `[]` |
| `restart_units` | Lista de units systemd permitidas para `unit_restart` | `[]` |

### Matriz de Políticas por Tier

| Tier | Tools de Leitura e Triagem | `stack_apply` / `stack_sync` / `stack_bootstrap` / `unit_restart` |
|---|---|---|
| `operational` | Permitido | Permitido nos alvos em allowlist |
| `critical` | Permitido | Permitido nos alvos em allowlist com `confirm=True` |
| `sensitive` | Permitido | Recusado (somente leitura) |

## Uso

### Configuração do Cliente MCP

Adicione `infra-agent-mcp` à configuração do seu cliente MCP:

```json
{
  "mcpServers": {
    "infra-agent": {
      "command": "uv",
      "args": ["--directory", "/path/to/infra-agent-mcp", "run", "infra-agent-mcp"],
      "env": {
        "INFRA_AGENT_HOSTS": "/path/to/infra-agent-mcp/hosts.yaml",
        "INFRA_AGENT_MAX_OUTPUT_CHARS": "32000"
      }
    }
  }
}
```

### Referência das Tools MCP

| Tool | Anotação | Parâmetros | Subcomando Remoto |
|---|---|---|---|
| `list_hosts` | Read-only | *(nenhum)* | *(YAML local)* |
| `audit_summary` | Read-only | `since_hours=168`, `host=""` | *(JSONL local)* |
| `host_vitals` | Read-only | `host: str` | `vitals` |
| `pve_guest_action` | Destrutiva | `host`, `vmid`, `action="start"\|"stop"\|"reboot"`, `confirm=False` | `pve-guest` |
| `pve_snapshot_list` | Read-only | `host: str`, `vmid: int` | `pve-snapshot-list` |
| `pve_snapshot_action` | Destrutiva | `host`, `vmid`, `action="create"\|"rollback"\|"delete"`, `name`, `confirm=False` | `pve-snapshot` (`create`/`delete` exigem prefixo `agent-`) |
| `pve_notes_get` | Read-only | `host: str`, `vmid: int` | `pve-notes-get` |
| `pve_notes_set` | Destrutiva | `host`, `vmid`, `notes: str`, `confirm=False` | `pve-notes-set` (`stdin`, máx. 16 KB, falha fechado se houver segredos) |
| `service_triage` | Read-only | `host: str`, `verbose=False` | `triage [verbose]` |
| `fleet_triage` | Read-only | `hosts: list[str] \| None = None`, `verbose=False` | `triage [verbose]` *(paralelo na frota)* |
| `pve_status` | Read-only | `host: str` | `pve-status` |
| `service_logs` | Read-only | `host`, `target`, `source="docker"\|"journal"`, `lines=50`, `since=""`, `errors_only=False`, `grep=""` | `docker-logs` / `journal` *(com filtros remotos opcionais)* |
| `stack_logs` | Read-only | `host`, `stack`, `lines=100`, `since=""`, `errors_only=False`, `grep=""` | `stack-logs` *(com filtros remotos opcionais)* |
| `stack_plan` | Read-only | `host`, `stack` | `stack-plan` *(inclui dica de `services=[...]` em stacks multi-serviço)* |
| `stack_job_status` | Read-only | `host`, `job_id`, `lines=80` | `stack-job-status` *(status e tail de log para jobs assíncronos de `stack_apply`/`stack_sync`; `lines` 1..500)* |
| `stack_updates` | Read-only | `host`, `check_registry=False` | `stack-updates <offline\|registry> ...` (tabela TSV de drift/sync em `allowed_stacks`; resolve `no-auth(<sha>)` localmente via `stack_repos`; `180s` se `check_registry=True`) |
| `fleet_updates` | Read-only | `hosts: list[str] \| None = None`, `check_registry=False` | `stack-updates` *(TSV consolidado em paralelo na frota)* |
| `stack_apply` | Destrutiva | `host`, `stack`, `action="pull"\|"up"\|"restart"\|"pull-up"\|"build"\|"up-build"\|"deploy"\|"down"`, `confirm=False`, `verify=False`, `services=None`, `async_job=False` | `stack-apply` (separa `build` de `up -d --no-build`; `async_job=True` executa `build`/`up-build`/`deploy` em background e retorna `JOB_ID` para `stack_job_status`; lista opcional `services` limita a serviços específicos, recusada com `down`; `down` nunca remove volumes e sempre exige `confirm=True`) |
| `stack_sync` | Destrutiva | `host`, `stack`, `branch="main"`, `repo_url=""`, `build=True`, `confirm=False`, `verify=False`, `services=None`, `async_job=False` | `stack-sync` (gera bundle Git local máx. 50 MiB, envia via `stdin`, `merge --ff-only`, separa `build` de `up -d --no-build`; `async_job=True` executa `build` em background e retorna `JOB_ID` para `stack_job_status`; lista opcional `services` limita o rebuild/recreate quando `build=True`) |
| `stack_bootstrap` | Destrutiva | `host`, `root`, `stack`, `source="git"\|"bundle"\|"compose"`, `repo_url=""`, `compose_yaml=""`, `confirm=False`, `branch="main"` | `stack-bootstrap` (`180s` de timeout; clona repo, envia bundle Git local máx. 50 MiB ou grava `docker-compose.yml` via `stdin` máx. 64 KB, valida, registra em `stacks.conf` + `hosts.generated.yaml` e faz rollback em falha) |
| `stack_env_set` | Destrutiva | `host`, `stack`, `env_file`, `confirm=False` | `stack-env-set` (envia `.env` local via `stdin` máx. 64 KB sem ecoar valores, grava `.env` `0600` atomicamente, retorna apenas `KEY=[SET]`) |
| `unit_restart` | Destrutiva | `host`, `unit`, `confirm=False` | `unit-restart` |

### Resources e Prompts MCP

**Resources Somente Leitura:**

| URI | MIME Type | Descrição |
|---|---|---|
| `infra://hosts` | `application/json` | Resumo higienizado dos hosts configurados, tiers, `INFRA_AGENT_MODE` e allowlists de stacks/units/VMIDs/raízes (sem `ssh_host` ou credenciais) |
| `infra://profiles/{host}` | `text/markdown` | Lê `profiles/<host>.md` confinado a `profiles/`, com redação de segredos e truncamento |
| `infra://audit/summary` | `text/plain` | Resumo recente das invocações locais das tools MCP a partir de `INFRA_AGENT_AUDIT_LOG` |

**Prompts Reutilizáveis:**

| Prompt | Argumentos | Fluxo |
|---|---|---|
| `triage_fleet` | `hosts=""` | Triagem somente leitura: `list_hosts` -> `fleet_triage` -> `service_logs` / `stack_logs` filtrados |
| `safe_stack_deploy` | `host`, `stack`, `services=""` | Deploy seguro por tier: `stack_plan` -> `stack_updates` -> `stack_sync` ou `stack_apply(verify=True)` (usando `services=[...]` quando apenas serviços específicos mudaram; respeitando `CHANGE_REQUEST`) -> `stack_logs` |

### Fluxos de Deploy Padronizados

1. **Bundle Local sem Chave na VM (padrão para builds na VM sem GHCR):**
   - Faça o bootstrap com `stack_bootstrap(..., source="bundle", repo_url=...)` e configure `stack_repos` em `hosts.yaml`.
   - Verifique divergências com `stack_updates` (resolve `no-auth(<sha>)` localmente via `stack_repos`), valide com `stack_plan` e envie atualizações via `stack_sync(host, stack, branch="main", build=True)` — sem armazenar chaves GitHub ou PATs na VM.
2. **GHCR / Registry (projetos com imagens pré-compiladas no CI):**
   - Faça o bootstrap com `stack_bootstrap(..., source="compose", compose_yaml=...)`, verifique imagens com `stack_updates(check_registry=True)`, valide com `stack_plan` e atualize via `stack_apply(..., action="pull-up")`.
3. **Legado com Deploy Key na VM (opcional):**
   - Instale `/etc/infra-agent-ctl/git_deploy_key` via `--deploy-key`, faça bootstrap com `source="git"` e atualize com `stack_apply(..., action="deploy")`.

### Perfis de VM e Skills Operacionais

- **Perfis locais de VM (`profiles/TEMPLATE.md`):** Copie [`profiles/TEMPLATE.md`](profiles/TEMPLATE.md) para `profiles/<vm>.md` (ignorado pelo Git via `profiles/*.md`) para manter um cartão operacional compacto e higienizado por VM/LXC, sincronizável com as Notas do Proxmox via `pve_notes_set`.
- **Skill de onboarding ([`.agent/skills/vm-onboarding/SKILL.md`](.agent/skills/vm-onboarding/SKILL.md)):** Guia triagem SSH estritamente somente leitura de uma nova VM -> gera `profiles/<vm>.md` sem segredos + sincroniza via `pve_notes_set` -> opcionalmente faz o bootstrap do `infra-agent-ctl` (`deploy/install-remote.sh --setup-user`) e gera trechos de `hosts.yaml`/`stacks.conf`.
- **Skill de manutenção segura ([`.agent/skills/vm-safe-ops/SKILL.md`](.agent/skills/vm-safe-ops/SKILL.md)):** Guia manutenção SSH protegida por snapshot (patches de SO, remediação de CVEs, upgrades) -> lê perfil -> cria snapshot `agent-<YYYYMMDD>-<slug>` -> executa com higiene contra prompt injection -> valida smoke tests -> faz rollback em falha -> atualiza perfil.
- **Skill de deploy de projetos ([`.agent/skills/project-deploy/SKILL.md`](.agent/skills/project-deploy/SKILL.md)):** Guia agentes leves em preflight (`list_hosts`, `host_vitals`, `service_triage`) -> `stack_bootstrap` (`git` / `compose`) -> `stack_plan` e `stack_apply` (`deploy`, `up-build`, `pull-up`) -> verificação (`stack_logs`, `service_triage`) -> regras de rollback e limpeza.

## Desenvolvimento

### Estrutura do Repositório

```text
infra-agent-mcp/
├── .agent/skills/           # Skills operacionais (vm-onboarding, vm-safe-ops, project-deploy)
├── deploy/                  # Instalador remoto, atualizador em lote e sudoers
├── docs/adr/                # Log de decisões arquiteturais
├── profiles/                # Template de perfil de VM (profiles/*.md ignorados no Git)
├── remote/                  # Dispatcher bash SSH ForceCommand (infra-agent-ctl)
├── src/infra_agent_mcp/     # Servidor FastMCP e enforcement de políticas
├── tests/                   # Testes unitários e de integração com mocks
├── AGENTS.md                # Governança e invariantes para agentes
├── hosts.example.yaml       # Inventário de exemplo
└── pyproject.toml           # Dependências, pytest e configuração do ruff
```

### Comandos de Validação

```bash
uv sync --extra dev
uv run pytest
uv run ruff check src tests
bash -n remote/infra-agent-ctl deploy/install-remote.sh
git diff --check
```

## Licença

Privado / Interno
