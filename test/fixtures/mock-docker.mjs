#!/usr/bin/env node
// Stand-in for `docker exec bitwarden-mssql /backup-db.sh`.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const dir = process.env.MOCK_BAK_DIR;
if (!dir) { process.stderr.write("MOCK_BAK_DIR is not set\n"); process.exit(1); }
mkdirSync(dir, { recursive: true });
writeFileSync(join(dir, "vault_FULL_triggered.BAK"), "BAK-bytes");
process.stdout.write("backup ok\n");
