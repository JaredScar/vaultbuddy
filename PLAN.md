# VaultBuddy — PLAN.md

## Goal
A third-party, open-source companion that gives Bitwarden/Vaultwarden users "buddy backup" for their vault. It works peer-to-peer between friends' NAS boxes and plugs into NAS-native offsite features (HexOS Buddy Backup, TrueNAS replication, Synology Hyper Backup) via a folder target.

## Status: v0.2
Everything in the v0.1 MVP, plus the follow-ups that can be done in the repo:

- [x] `@bitwarden/cli` pinned at 2026.11.1 in the Dockerfile (the release whose export/import flags this code drives)
- [x] Secrets from `*_FILE` env vars. The export password is not placed on `bw`'s command line (a preload, or `--passwordenv` / `--passwordfile` when the CLI grows them). Import uses `--passwordenv`.
- [x] `restore --import` (`bw import` plus attachment re-upload by item name)
- [x] NAS presets: TrueNAS YAML, HexOS YAML, Unraid template, Synology and UGREEN compose (`packaging/`)
- [x] HexOS app-backup manifest (`vaultbuddy hook manifest` / `hook pre-backup`)
- [x] Dashboard: invite QR, per-target health history, restore wizard
- [x] Optional pinned self-signed TLS. Tailscale/WireGuard stays the NAT path; there is no bundled relay
- [x] Sources: official self-hosted Bitwarden (newest MSSQL `.BAK` plus bwdata files, optional `/backup-db.sh`) and Secrets Manager via `bws`
- [x] Fuzz test on the snapshot parser, and a rate limit on every peer endpoint
- [x] GitHub Actions release: Windows setup program, Debian packages (amd64 and arm64), and a GHCR image

## Still needs a person
1. **Live vaults.** Run a backup against a real bitwarden.com (or bitwarden.eu) account and against Vaultwarden 1.3x. The Dockerfile pin is the CLI version the code is written for, not a certification of those servers.
2. **Catalog publishing.** The TrueNAS, HexOS, Unraid, Synology, and UGREEN files are in `packaging/`. Submitting them to each catalog needs an account there.
3. **Third-party crypto review** before calling this 1.0.
4. **A relay, if you want one.** NAT traversal beyond Tailscale, WireGuard, or a port forward is not built; it would need a relay host you operate.

## Non-goals
- Replacing Bitwarden's own sync or server.
- Two-way sync between buddies. Backups are one-way; for mutual backups, pair twice.
- Storing any secret your buddy could read.

## Naming / trademark
Keep "Bitwarden" out of the product name. Describe it as "for Bitwarden & Vaultwarden" with an unofficial disclaimer.
