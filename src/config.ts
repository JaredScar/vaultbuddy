import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";

export interface BitwardenCliSource {
  type: "bitwarden-cli";
  name: string;
  /** e.g. https://vault.bitwarden.com, https://vault.bitwarden.eu, or your self-hosted URL */
  server: string;
  /** Env var names holding secrets — secrets never live in the config file. */
  clientIdEnv?: string;
  clientSecretEnv?: string;
  passwordEnv?: string;
  organizationIds?: string[];
  includeAttachments?: boolean;
  /** Path to the bw binary (default: "bw" on PATH). */
  bwPath?: string;
}

export interface VaultwardenDataSource {
  type: "vaultwarden-data";
  name: string;
  /** Vaultwarden's /data directory (db.sqlite3, attachments/, sends/, rsa_key*, config.json). */
  path: string;
}

export interface BitwardenSelfhostSource {
  type: "bitwarden-selfhost";
  name: string;
  /**
   * Bitwarden install directory (contains bitwarden.sh) or bwdata itself.
   * The newest mssql/backups/*.BAK is copied, plus env/, attachments and data-protection keys.
   */
  path: string;
  /** Run `docker exec <mssqlContainer> /backup-db.sh` before copying. Default false (use the nightly .BAK). */
  triggerBackup?: boolean;
  /** Docker container that serves /backup-db.sh. Default bitwarden-mssql. */
  mssqlContainer?: string;
  dockerPath?: string;
}

export interface BitwardenSecretsSource {
  type: "bitwarden-secrets";
  name: string;
  /** Env var holding the machine-account access token. Default BWS_ACCESS_TOKEN. A *_FILE variant is also read. */
  accessTokenEnv?: string;
  /** EU or self-hosted base URL. Omit for bitwarden.com. */
  server?: string;
  /** If set, only these project ids. Otherwise every project the token can see. */
  projectIds?: string[];
  /** Path to the bws binary (default: bws on PATH, or $VAULTBUDDY_BWS_PATH). */
  bwsPath?: string;
}

export type SourceConfig = BitwardenCliSource | VaultwardenDataSource | BitwardenSelfhostSource | BitwardenSecretsSource;

export interface BuddyTarget {
  type: "buddy";
  /** Name of a paired peer (see `vaultbuddy peers`). */
  peer: string;
}

export interface FolderTarget {
  type: "folder";
  /**
   * A directory on your NAS — e.g. a HexOS encrypted folder that is already in a
   * Buddy Backup relationship, a TrueNAS replicated dataset, or a Synology
   * Hyper Backup source. VaultBuddy only ever writes encrypted .vbk files here.
   */
  path: string;
}

export type TargetConfig = BuddyTarget | FolderTarget;

export interface Retention {
  keepLast: number;
  keepDaily: number;
  keepWeekly: number;
  keepMonthly: number;
}

export interface Config {
  name: string;
  dataDir: string;
  workDir?: string;
  listen: { host: string; port: number; publicUrl?: string; tls?: boolean | { cert: string; key: string } };
  dashboard: { host: string; port: number; enabled: boolean };
  sources: SourceConfig[];
  targets: TargetConfig[];
  schedule: { backupAt: string; verifyWeekday: number | null };
  retention: Retention;
  receiver: { enabled: boolean; appendOnlyDays: number; defaultQuotaMB: number; maxUploadMB: number; rateLimitPerMinute: number };
  notify: { webhookUrl?: string; onSuccess: boolean };
}

export const DEFAULTS: Config = {
  name: "my-nas",
  dataDir: "./vaultbuddy-data",
  listen: { host: "0.0.0.0", port: 7787 },
  dashboard: { host: "127.0.0.1", port: 7788, enabled: true },
  sources: [],
  targets: [],
  schedule: { backupAt: "03:15", verifyWeekday: 0 },
  retention: { keepLast: 7, keepDaily: 14, keepWeekly: 8, keepMonthly: 12 },
  receiver: { enabled: true, appendOnlyDays: 7, defaultQuotaMB: 1024, maxUploadMB: 2048, rateLimitPerMinute: 120 },
  notify: { onSuccess: false },
};

export function configPath(explicit?: string): string {
  return resolve(
    explicit ??
      process.env.VAULTBUDDY_CONFIG ??
      (existsSync("/config/vaultbuddy.json") ? "/config/vaultbuddy.json" : "./vaultbuddy.json"),
  );
}

export function loadConfig(explicit?: string): Config {
  const p = configPath(explicit);
  let user: Partial<Config> = {};
  if (existsSync(p)) {
    user = JSON.parse(readFileSync(p, "utf8"));
  }
  const cfg: Config = {
    ...DEFAULTS,
    ...user,
    listen: { ...DEFAULTS.listen, ...user.listen },
    dashboard: { ...DEFAULTS.dashboard, ...user.dashboard },
    schedule: { ...DEFAULTS.schedule, ...user.schedule },
    retention: { ...DEFAULTS.retention, ...user.retention },
    receiver: { ...DEFAULTS.receiver, ...user.receiver },
    notify: { ...DEFAULTS.notify, ...user.notify },
    sources: user.sources ?? [],
    targets: user.targets ?? [],
  };
  if (process.env.VAULTBUDDY_DATA_DIR) cfg.dataDir = process.env.VAULTBUDDY_DATA_DIR;
  cfg.dataDir = resolve(cfg.dataDir);
  validate(cfg);
  return cfg;
}

function validate(cfg: Config) {
  if (!/^\d{2}:\d{2}$/.test(cfg.schedule.backupAt)) throw new Error(`schedule.backupAt must be "HH:MM"`);
  for (const s of cfg.sources) {
    if (s.type === "bitwarden-cli" && !s.server) throw new Error(`source ${s.name}: server is required`);
    if (s.type === "vaultwarden-data" && !s.path) throw new Error(`source ${s.name}: path is required`);
    if (s.type === "bitwarden-selfhost" && !s.path) throw new Error(`source ${s.name}: path is required`);
    if (s.type === "bitwarden-secrets" && s.server && !/^https?:\/\//i.test(s.server)) throw new Error(`source ${s.name}: server must be an http(s) URL`);
  }
  const tls = cfg.listen.tls;
  if (tls && typeof tls === "object" && (!tls.cert || !tls.key)) throw new Error("listen.tls.cert and listen.tls.key are both required");
  if (!Number.isInteger(cfg.receiver.rateLimitPerMinute) || cfg.receiver.rateLimitPerMinute < 1) {
    throw new Error("receiver.rateLimitPerMinute must be a positive integer");
  }
  const names = new Set<string>();
  for (const s of cfg.sources) {
    if (!/^[a-z0-9][a-z0-9_-]{0,40}$/i.test(s.name)) throw new Error(`invalid source name "${s.name}"`);
    if (names.has(s.name)) throw new Error(`duplicate source name "${s.name}"`);
    names.add(s.name);
  }
}
