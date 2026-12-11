# VaultBuddy packaging

GitHub Actions (`.github/workflows/release.yml`) builds the Windows setup program and the Debian packages on a version tag, and publishes `ghcr.io/jaredscar/vaultbuddy`. The compose files below are the NAS install presets. Publishing them into the TrueNAS, HexOS, Unraid, or Synology catalogs is a separate step that needs an account on each catalog.

Build the image from the repository root first: `docker compose build` (or `docker build -t vaultbuddy:latest .`).

| NAS | File | How to install |
|---|---|---|
| TrueNAS SCALE | `truenas/docker-compose.yml` | Apps → Discover Apps → Custom App, or Install via YAML |
| HexOS | `hexos/docker-compose.yml` and `hexos/app-backup.json` | Install via YAML. `app-backup.json` is the manifest for an app-aware buddy backup: run `vaultbuddy hook pre-backup` before replicating the folder target |
| Unraid | `unraid/vaultbuddy.xml` | Community Apps template. Point the repository at `vaultbuddy:latest` after building, or at an image you publish |
| Synology | `synology/docker-compose.yml` | Container Manager → Project → Create from compose |
| UGREEN | `ugreen/docker-compose.yml` | Docker app → Compose |

`vaultbuddy hook manifest` prints the same manifest as `hexos/app-backup.json`. `vaultbuddy hook pre-backup` runs a backup into the configured targets.

Set `BW_CLIENTID`, `BW_CLIENTSECRET`, and `BW_PASSWORD`, or the `*_FILE` variants for Docker secrets. For a Secrets Manager source, set `BWS_ACCESS_TOKEN` or `BWS_ACCESS_TOKEN_FILE` and install the `bws` binary on `PATH`.
