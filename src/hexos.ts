/**
 * Manifest HexOS (or any NAS) can call so an app prepares its own offsite copy.
 * `vaultbuddy hook manifest` prints this. `vaultbuddy hook pre-backup` runs a backup
 * into the configured folder target before the NAS replicates that folder.
 */
export const HEXOS_APP_BACKUP = {
  schema: "hexos.app-backup/v1",
  app: "vaultbuddy",
  description:
    "Pre-backup hook: VaultBuddy writes AES-256-GCM snapshots (.vbk) and an encrypted recovery bundle into a folder the NAS already replicates. The buddy only ever sees ciphertext.",
  preBackup: {
    command: ["vaultbuddy", "hook", "pre-backup"],
    timeoutSec: 3600,
  },
  output: {
    include: ["**/*.vbk", "**/recovery-bundle.enc", "**/README.txt"],
    encrypted: true,
  },
} as const;
