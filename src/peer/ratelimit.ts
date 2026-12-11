/** Sliding-window counter. One process, one buddy endpoint. */
export class RateLimiter {
  private hits = new Map<string, number[]>();

  allow(key: string, limit: number, windowMs = 60_000): boolean {
    const now = Date.now();
    const arr = this.hits.get(key) ?? [];
    let drop = 0;
    while (drop < arr.length && now - arr[drop] >= windowMs) drop++;
    if (drop) arr.splice(0, drop);
    if (arr.length >= limit) {
      this.hits.set(key, arr);
      return false;
    }
    arr.push(now);
    this.hits.set(key, arr);
    if (this.hits.size > 20_000) {
      for (const [k, v] of this.hits) {
        if (!v.length || now - v[v.length - 1] >= windowMs) this.hits.delete(k);
      }
    }
    return true;
  }
}
