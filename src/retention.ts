import type { Retention } from "./config.js";

export function snapshotIdFor(date: Date, suffix: string): string {
  return date.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z") + "-" + suffix;
}

export function dateOfSnapshotId(id: string): Date | null {
  const m = id.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z/);
  if (!m) return null;
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
}

const isoWeek = (d: Date) => {
  const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const day = t.getUTCDay() || 7;
  t.setUTCDate(t.getUTCDate() + 4 - day);
  const y0 = new Date(Date.UTC(t.getUTCFullYear(), 0, 1));
  return `${t.getUTCFullYear()}-W${Math.ceil(((+t - +y0) / 86_400_000 + 1) / 7)}`;
};

/**
 * Grandfather-father-son selection. Returns the ids to KEEP.
 * Snapshots whose id has no parseable date are always kept (never delete what we don't understand).
 */
export function selectKeep(ids: string[], r: Retention): Set<string> {
  const dated = ids
    .map((id) => ({ id, d: dateOfSnapshotId(id) }))
    .filter((x): x is { id: string; d: Date } => x.d !== null)
    .sort((a, b) => +b.d - +a.d); // newest first
  const keep = new Set(ids.filter((id) => dateOfSnapshotId(id) === null));

  dated.slice(0, Math.max(1, r.keepLast)).forEach((x) => keep.add(x.id));
  const bucket = (n: number, key: (d: Date) => string) => {
    const seen = new Set<string>();
    for (const x of dated) {
      if (seen.size >= n) break;
      const k = key(x.d);
      if (!seen.has(k)) {
        seen.add(k);
        keep.add(x.id); // newest in each bucket
      }
    }
  };
  bucket(r.keepDaily, (d) => d.toISOString().slice(0, 10));
  bucket(r.keepWeekly, isoWeek);
  bucket(r.keepMonthly, (d) => d.toISOString().slice(0, 7));
  return keep;
}
