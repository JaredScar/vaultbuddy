import { spawn } from "node:child_process";
import { closeSync, openSync, readSync } from "node:fs";

export function isNodeScript(bin: string): boolean {
  if (/\.(mjs|cjs|js)$/i.test(bin)) return true;
  let fd: number | undefined;
  try {
    fd = openSync(bin, "r");
    const buf = Buffer.alloc(160);
    const n = readSync(fd, buf, 0, buf.length, 0);
    const head = buf.subarray(0, n).toString("utf8");
    return head.startsWith("#!") && /node/.test(head);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ }
  }
}

export interface RunOpts {
  stdin?: string;
  timeoutMs?: number;
  /** Removed from the child environment. */
  unset?: string[];
  /** Args placed between the node binary and the script (`--require`, …). Node scripts only. */
  nodePrefix?: string[];
}

/** Run a command and capture stdout. stderr is kept for the error and never logged here. */
export function runCommand(bin: string, args: string[], env: NodeJS.ProcessEnv = {}, opts: RunOpts = {}): Promise<string> {
  const cmdEnv: NodeJS.ProcessEnv = { ...process.env, ...env };
  for (const k of opts.unset ?? []) delete cmdEnv[k];
  const nodeScript = isNodeScript(bin);
  if (opts.nodePrefix?.length && !nodeScript) {
    return Promise.reject(new Error(`${bin} is not a Node script; cannot use a preload`));
  }
  const cmd = nodeScript ? process.execPath : bin;
  const cmdArgs = nodeScript ? [...(opts.nodePrefix ?? []), bin, ...args] : args;
  const timeoutMs = opts.timeoutMs ?? 120_000;
  const max = 256 * 1024 * 1024;

  return new Promise((resolve, reject) => {
    const child = spawn(cmd, cmdArgs, { env: cmdEnv, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let outLen = 0;
    let settled = false;
    const timer = setTimeout(() => {
      child.kill();
      finish(() => reject(new Error(`${label(bin)} ${args[0] ?? ""} timed out`)));
    }, timeoutMs);
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };
    child.stdout?.on("data", (c: Buffer) => {
      outLen += c.length;
      if (outLen > max) {
        child.kill();
        finish(() => reject(new Error(`${label(bin)} ${args[0] ?? ""} produced too much output`)));
        return;
      }
      out.push(c);
    });
    child.stderr?.on("data", (c: Buffer) => {
      if (Buffer.concat(err).length < 16_384) err.push(c);
    });
    child.on("error", (e) => finish(() => reject(e)));
    child.on("close", (code) => {
      finish(() => {
        if (code !== 0) {
          const why = Buffer.concat(err).toString().trim().split("\n").slice(-3).join(" | ");
          reject(new Error(`${label(bin)} ${args[0] ?? ""} failed: ${why || "exit " + code}`));
        } else resolve(Buffer.concat(out).toString());
      });
    });
    if (opts.stdin !== undefined) child.stdin?.end(opts.stdin);
    else child.stdin?.end();
  });
}

function label(bin: string) {
  const s = bin.replace(/\\/g, "/");
  return s.slice(s.lastIndexOf("/") + 1);
}
