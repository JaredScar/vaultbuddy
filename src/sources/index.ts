import type { SourceConfig } from "../config.js";
import { collectBitwardenCli } from "./bitwarden-cli.js";
import { collectBitwardenSecrets } from "./bitwarden-secrets.js";
import { collectBitwardenSelfhost } from "./bitwarden-selfhost.js";
import { collectVaultwardenData } from "./vaultwarden-data.js";

export interface SourceContext {
  exportPassword: string;
  workDir?: string;
}

export interface SourceResult {
  items?: number;
  files: number;
  meta?: Record<string, unknown>;
}

export function collect(src: SourceConfig, outDir: string, ctx: SourceContext): Promise<SourceResult> {
  switch (src.type) {
    case "bitwarden-cli":
      return collectBitwardenCli(src, outDir, ctx);
    case "vaultwarden-data":
      return collectVaultwardenData(src, outDir);
    case "bitwarden-selfhost":
      return collectBitwardenSelfhost(src, outDir);
    case "bitwarden-secrets":
      return collectBitwardenSecrets(src, outDir, ctx);
    default:
      throw new Error(`unknown source type ${(src as { type: string }).type}`);
  }
}
