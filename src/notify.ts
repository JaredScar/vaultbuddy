import type { Config } from "./config.js";
import { log } from "./log.js";

/**
 * Fire-and-forget webhook. Body works for Discord ({content}), Slack ({text}),
 * and ntfy / generic receivers (which can read {title, message, ok}).
 */
export async function notify(cfg: Config, ok: boolean, title: string, message: string) {
  if (!cfg.notify.webhookUrl) return;
  if (ok && !cfg.notify.onSuccess) return;
  const text = `${ok ? "✅" : "🚨"} **VaultBuddy (${cfg.name})** — ${title}\n${message}`;
  try {
    await fetch(cfg.notify.webhookUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ content: text, text, title, message, ok }),
      signal: AbortSignal.timeout(10_000),
    });
  } catch (e) {
    log.warn("webhook notification failed:", (e as Error).message);
  }
}
