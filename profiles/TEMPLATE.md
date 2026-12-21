# VM Profile: `<hostname>`

<!-- Compact, token-efficient operational card. Keep scrubbed (no secrets/tokens/passwords) so it syncs cleanly via pve_notes_set (<= 16384 bytes). Copy to profiles/<vm>.md (gitignored). -->

## Identity

- **Hostname:** `<hostname>`
- **SSH Alias:** `<ssh-alias>`
- **Proxmox:** host `<pve-host>` | VMID `<vmid>` | type `<qemu|lxc>`
- **Tier / Role:** `<operational|critical|sensitive>` | `<role>`
- **Tags:** `<flat lowercase, e.g. operational;manual;docker;apps (tier, management, runtime, workload)>`
- **Last Verified:** `<YYYY-MM-DD>`

## OS & Packages

- **Distro:** `<e.g. Debian 12 (bookworm)>`
- **Kernel:** `<uname -r>`
- **Package Manager:** `<apt|dnf|apk>`
- **Auto-Updates:** `<unattended-upgrades: enabled|disabled>`
- **Disk Layout:** `<root device/fs, extra mounts>`

## Services & Docker Stacks

| Kind | Name | Path / Unit | Notes |
|---|---|---|---|
| systemd | `<service>` | `<unit.service>` | `<purpose>` |
| compose | `<stack>` | `</opt/stacks/stack>` | `<key containers, data dir>` |

## Listening Ports & Firewall

| Port / Proto | Bind | Process / Service | Exposure |
|---|---|---|---|
| `22/tcp` | `0.0.0.0` | `sshd` | `<LAN / VPN only>` |
| `<port/tcp>` | `<127.0.0.1\|0.0.0.0>` | `<service>` | `<reverse proxy / internal>` |

- **Firewall / IDS:** `<ufw status / nftables / fail2ban jails>`

## Smoke Tests (Read-Only)

```bash
# Run after maintenance to verify health:
systemctl --failed --no-pager
# docker ps --format '{{.Names}}\t{{.Status}}'
# curl -fsS http://127.0.0.1:<port>/health
```

## Snapshot Caveats

- **Storage Backend:** `<zfs|lvm-thin|qcow2|dir>` (snapshots supported: `<yes|no>`)
- **Quiesce / State Notes:** `<e.g. disk-only default; flush/pause DB or stop writer before snapshotting>`
- **Exclusions:** `<e.g. LXC bind mounts or NFS shares NOT covered by PVE snapshots>`

## Do-Not-Touch Rules

- `<e.g. Never restart <critical-unit> outside maintenance window>`
- `<e.g. Never modify /etc/wireguard/* or network bridge config remotely>`
- `<e.g. Never delete human/backup snapshots; only agent-* snapshots with explicit confirmation>`

## MCP Bootstrap Status

- **infra-agent-ctl:** `<not installed|installed (writable)|installed (readonly)>`
- **hosts.yaml Entry:** `<absent|configured as <name>>`
- **Remote Allowlists:** `stacks.conf` `<n/a|synced>` | `vmids.conf` on PVE `<absent|synced>`
