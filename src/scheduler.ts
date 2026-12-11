import type { Config } from "./config.js";
import type { Store } from "./store.js";
import { runBackup, verifyBackups } from "./backup.js";
import { log } from "./log.js";

/** Next local time at HH:MM strictly after `from`. */
export function nextRun(hhmm: string, from = new Date()): Date {
  const [h, m] = hhmm.split(":").map(Number);
  const d = new Date(from);
  d.setHours(h, m, 0, 0);
  if (d <= from) d.setDate(d.getDate() + 1);
  return d;
}

export function startScheduler(cfg: Config, store: Store): { stop: () => void; next: () => Date } {
  let timer: NodeJS.Timeout | undefined;
  let next = nextRun(cfg.schedule.backupAt);

  const tick = async () => {
    try {
      await runBackup(cfg, store);
      if (cfg.schedule.verifyWeekday !== null && new Date().getDay() === cfg.schedule.verifyWeekday) {
        const v = await verifyBackups(cfg, store);
        log.info(`weekly restore test: ${v.ok ? "passed" : "FAILED"}`);
      }
    } catch (e) {
      log.error("scheduled backup failed:", (e as Error).message);
    }
    arm();
  };

  const arm = () => {
    next = nextRun(cfg.schedule.backupAt);
    // Re-check at most hourly so sleeping/suspended hosts and DST shifts self-correct.
    const wait = Math.min(next.getTime() - Date.now(), 3600_000);
    timer = setTimeout(() => (Date.now() >= next.getTime() - 1000 ? void tick() : arm()), Math.max(wait, 1000));
  };

  arm();
  log.info(`next backup at ${next.toString()}`);
  return { stop: () => timer && clearTimeout(timer), next: () => next };
}
