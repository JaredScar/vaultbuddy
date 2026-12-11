# VaultBuddy

**Encrypted buddy backups for Bitwarden and Vaultwarden vaults.** Back up your password vault to a friend's NAS (and theirs to yours), or drop encrypted snapshots into a folder that your NAS already replicates offsite. HexOS Buddy Backup is the obvious example.

> Unofficial, community-built. Not affiliated with or endorsed by Bitwarden, Inc. or HexOS.

## Why

Self-hosting a password manager is easy. Not losing it is the hard part. If your NAS dies (or gets ransomwared), the server *and* its backups usually go with it. Linus has been pushing for NAS software to support self-hosted password managers with buddy backups. VaultBuddy is a third-party take on that idea for the Bitwarden ecosystem:

- **Sources.** Uses the official `bw` CLI against bitwarden.com, bitwarden.eu, official self-hosted, or Vaultwarden. It can also take a consistent online copy of a Vaultwarden `/data` directory.
- **Targets.**
  - **Buddy:** a friend's VaultBuddy node, over a signed, key-pinned protocol.
  - **Folder:** any share, such as a HexOS encrypted folder in a Buddy Backup relationship, a TrueNAS replicated dataset, or Synology Hyper Backup.
- **Zero knowledge for your buddy.** Snapshots are AES-256-GCM encrypted before they leave your box. Your buddy only sees sizes and timestamps.
- **Restore tests, not green checkmarks.** A weekly job pulls the newest snapshot from every target, decrypts it and hash-checks every file.
- **Disaster recovery from one code.** Lost the whole NAS? A single recovery code is enough. With it and your buddy's address (or a copy of your folder target) you can rebuild on a fresh machine.

```
 ┌──────────── your NAS ─────────────┐                       ┌──── buddy's NAS ────┐
 │ bw CLI / Vaultwarden data         │  signed + pinned      │ VaultBuddy receiver │
 │   → pw-protected encrypted_json   │  Ed25519 requests     │  quota, immutable,  │
 │   → tar → AES-256-GCM (.vbk) ─────┼──────────────────────▶│  7-day append-only  │
 │                 └─────────────────┼─▶ /share/hexos-buddy ─┼─▶ (HexOS Buddy      │
 │ dashboard :7788  scheduler        │      (folder target)  │    Backup, ZFS repl)│
 └───────────────────────────────────┘                       └─────────────────────┘
```

## Dashboard

The daemon serves a local page on port 7788. It shows the last backup and restore test, who you are paired with, and how much you are storing for other people.

![VaultBuddy status: last backup, restore test, buddies, and hosted storage](docs/dashboard.png)

The same page creates a pairing invite (the QR code is the invite), decrypts a snapshot on this NAS, and keeps one health row per target for every backup and restore test.

![VaultBuddy invite QR, restore wizard, target health, and recent snapshots](docs/dashboard-tools.png)

## Quick start (Docker)

```bash
mkdir -p config data && cp examples/vaultbuddy.example.json config/vaultbuddy.json   # edit it
docker compose build
docker compose run --rm vaultbuddy init        # ⚠ prints your RECOVERY KIT once — store it off this NAS
docker compose up -d
```

Set `BW_CLIENTID`, `BW_CLIENTSECRET` (Web vault → Settings → Security → Keys → *View API key*) and `BW_PASSWORD` in the container environment. Secrets never go in the config file. Each of those names also accepts a `_FILE` variant (`BW_PASSWORD_FILE=/run/secrets/bw_password`) for Docker secrets; the file wins when both are set.

### Windows or Debian installer

[GitHub Releases](https://github.com/JaredScar/vaultbuddy/releases) are built by Actions when a version tag is pushed. The installers bundle Node.js. They do not include the Bitwarden `bw` CLI; the container image does.

- **Windows x64:** run `VaultBuddy-Setup-<version>-win-x64.exe`. It adds `vaultbuddy` to your user PATH. The file is not code-signed, so SmartScreen may ask you to keep it. Open a new terminal afterward.
- **Debian / Ubuntu:** `sudo apt install ./vaultbuddy_<version>_amd64.deb` (the `arm64` package is for ARM).

The NAS image is `ghcr.io/jaredscar/vaultbuddy`. Compose files for TrueNAS, HexOS, Unraid, Synology, and UGREEN are in `packaging/`.

### Pair with a buddy

On **their** NAS (the one that will store your backups):

```bash
docker compose exec vaultbuddy node dist/cli.js invite --name jared --quota 2GB --url http://their-nas.tailnet.ts.net:7787
# → vb1.eyJ1Ijoi…   + their key fingerprint
```

On **your** NAS:

```bash
docker compose exec vaultbuddy node dist/cli.js pair vb1.eyJ1Ijoi…
# ✓ Paired with "alex-nas" — key fingerprint C381-864B-40F0-C285 (confirm with them)
```

Read the fingerprints to each other once. After that, every request is signed and pinned. Want mutual backups? Repeat in the other direction.

**Reachability:** the path that needs no extra relay is [Tailscale](https://tailscale.com) or WireGuard between the two NAS boxes. A port forward or reverse proxy also works. The protocol is safe over plain HTTP: payloads are encrypted, and requests and responses are signed.

**TLS:** set `"listen": { "tls": true }` to serve the buddy endpoint with a self-signed certificate generated on first start and pinned by sha256. Invites carry the pin, and a buddy refuses to send if the certificate does not match. Bring your own certificate with `"tls": { "cert": "/config/cert.pem", "key": "/config/key.pem" }`. Write the pin down next to the recovery kit (`vaultbuddy peers` prints it). Disaster recovery to a self-signed buddy needs `--tls-pin`. A public certificate (reverse proxy) needs no pin.

### Use HexOS Buddy Backup (or any replicated share)

Mount a folder that is already being backed up offsite and add it as a target:

```json
"targets": [{ "type": "folder", "path": "/targets/hexos-buddy" }]
```

VaultBuddy writes only `.vbk` snapshots, an encrypted `recovery-bundle.enc` and a README there. HexOS then encrypts and ships the folder as usual, so the vault ends up double-encrypted with zero extra setup on the buddy's side.

## Commands

| Command | What it does |
|---|---|
| `init` | Create node keys, print the recovery kit |
| `invite --name <buddy>` / `pair <vb1…>` | Pair two nodes |
| `daemon` | Buddy endpoint + nightly schedule + weekly restore test + dashboard |
| `backup` | Snapshot now, ship to every target, apply retention |
| `snapshots` | List what's stored on each target |
| `verify` | Restore test across all targets |
| `restore <id\|latest> --out <dir> [--import]` | Decrypt to a folder. `--import` runs `bw import` and re-uploads attachments |
| `recover --code … --buddy <url> --node-id <id> [--tls-pin …]` / `--folder <path>` | Rebuild keys on a new machine |
| `hook manifest` / `hook pre-backup` | Print the HexOS app-backup manifest, or run a backup as that hook |
| `peers`, `unpair`, `status` | Housekeeping |

## Restoring

```bash
vaultbuddy restore latest --out ./restored
vaultbuddy restore latest --out ./restored --import   # bw import + attachment re-upload into the account in BW_* 
```

- **Bitwarden sources:** `personal/vault.json` is a *password-protected* encrypted export, so it imports into **any** Bitwarden account. Use Web vault → Tools → Import data → *Bitwarden (json)*, or `bw import bitwardenjson`. The file password is printed. `--import` does that with the official CLI and re-uploads attachments by item name (names that collide are skipped). Organization exports need `--organizationid` of the *target* org. Attachments are also on disk under `attachments/`.
- **Vaultwarden sources:** stop Vaultwarden and copy `vaultwarden/*` into its `/data` volume.

## Security model

| Threat | Mitigation |
|---|---|
| Buddy is curious | Data is AES-256-GCM encrypted with keys only you hold. The buddy sees sizes, ids and times. |
| Buddy or disk corrupts or swaps data | Chunked GCM with the header bound into every chunk, a final-chunk flag (truncation detection) and a snapshot-id check on restore. Weekly restore tests catch problems early. |
| Ransomware on *your* NAS deletes offsite copies | The receiver enforces an append-only window (default 7 days) and immutable snapshots, and keeps keyring history. |
| MITM / impersonation | Ed25519 keys pinned at pairing, signed requests (timestamp + nonce + body hash), signed responses, and invites bound to the issuer's key. |
| Your NAS is gone | The recovery code derives (via HKDF) a wrap key and a separate auth token. The buddy releases the encrypted bundle only to the token holder, and only the code can open it. |
| Plaintext on disk during export | Staging lives in the work dir: tmpfs in the provided compose file, best-effort shredding, and the `bw` profile isolated per run. |

Known limitations: the recovery code is as powerful as your master password, so keep it offline. Clock skew of more than 5 minutes between nodes breaks auth; run NTP. `bw` 2026.11.1 still has no `--passwordenv` on `export`; VaultBuddy passes that password through a preload so it is not on the command line or in the environment (the session uses `BW_SESSION`, and `bw import` uses `--passwordenv`). If a newer CLI adds `--passwordenv` or `--passwordfile` on export, those are used instead. Secrets Manager values and a self-hosted `env/` directory are plaintext inside the snapshot until VaultBuddy's encryption wraps them. There is no bundled NAT relay — use Tailscale, WireGuard, or a port forward. A third-party review of the cryptography has not been done.

## Development

```bash
npm install
npm test        # unit + two-node end-to-end (mock bw CLI, fake Vaultwarden)
npm run build && node dist/cli.js help
```

Requires Node ≥ 22.5 (uses `node:sqlite`). Runtime dependencies: `tar` and `qrcode` (invite QR codes on the dashboard).

Other sources, set beside `bitwarden-cli` / `vaultwarden-data`:

```json
{ "type": "bitwarden-selfhost", "name": "official", "path": "/opt/bitwarden", "triggerBackup": false }
{ "type": "bitwarden-secrets", "name": "sm", "server": "https://vault.bitwarden.eu" }
```

`bitwarden-selfhost` copies the newest `mssql/backups/*.BAK` plus `env/`, attachments, and data-protection keys. `triggerBackup: true` runs `docker exec bitwarden-mssql /backup-db.sh` first (the Docker socket has to be available). `bitwarden-secrets` uses the `bws` CLI and `BWS_ACCESS_TOKEN` (or `BWS_ACCESS_TOKEN_FILE`).

NAS install presets (TrueNAS, HexOS, Unraid, Synology, UGREEN) are in `packaging/`. The dashboard on port 7788 can create an invite QR, shows per-target health, and has a restore wizard. `listen.tls: true` turns on the pinned certificate described above.

The image pins `@bitwarden/cli` at 2026.11.1. That pin matches the CLI flags VaultBuddy drives. It is not a certification against a live bitwarden.com or Vaultwarden account — that still has to be run with real credentials.
