/**
 * In-memory counts, per UTC day:
 *  - ceilings: asks and skill runs, per provider and per space. The box refuses past the ceiling,
 *    whatever Allspice's API asks for, so a provider's content cannot be drained by volume. A
 *    skill run counts once, at its first step, however many steps it takes.
 *  - uses: asks and skill runs that opened a provider's content, reported on receipts by day
 *    and, when the call named an item (a library or skill), by item and day.
 *  - resumed steps per run: a state can be sent again (a retry after a network error, or on
 *    purpose), and each call is a model step. The step number inside the state stops a run at its
 *    step cap, but replaying an older state repeats a step without counting a new run, so the box
 *    also caps the model steps it takes for any one run (by its run id) in this process.
 * Counts start at zero when the box starts (receipts say when counting began).
 */
import type { Limits } from "../config.ts";

export function utcDay(time: number): string {
  return new Date(time).toISOString().slice(0, 10);
}

const KEEP_DAYS = 400;
/** Runs whose resumed steps are remembered at once; past this the oldest are forgotten. */
const MAX_TRACKED_RUNS = 100_000;

type ByDay = Map<string, number>;

export class Counters {
  private readonly attempts = new Map<string, number>();
  private readonly uses = new Map<string, ByDay>();
  private readonly itemUses = new Map<string, Map<string, ByDay>>();
  private readonly runSteps = new Map<string, { steps: number; until: number }>();
  readonly countingSince: Date;
  private readonly limits: Limits;
  private readonly now: () => number;

  constructor(limits: Limits, now: () => number = Date.now) {
    this.limits = limits;
    this.now = now;
    this.countingSince = new Date(now());
  }

  /** Counts one ask against both ceilings; false (and nothing counted) when either is reached. */
  takeAsk(providerId: string, spaceId: string | undefined): boolean {
    return this.take(
      "",
      providerId,
      spaceId,
      this.limits.asksPerProviderPerDay,
      this.limits.asksPerSpacePerDay,
    );
  }

  /** Counts one skill run (its first step) against both skill-run ceilings. */
  takeSkillRun(providerId: string, spaceId: string | undefined): boolean {
    return this.take(
      "r",
      providerId,
      spaceId,
      this.limits.skillRunsPerProviderPerDay,
      this.limits.skillRunsPerSpacePerDay,
    );
  }

  /**
   * Counts one resumed step of a run (`runId`, the hash of its wrapped run key) until `until`, the
   * run's expiry. False (and nothing counted) once `max` resumed steps were taken for that run.
   */
  takeRunStep(runId: string, until: number, max: number): boolean {
    const now = this.now();
    const entry = this.runSteps.get(runId);
    const steps = entry && entry.until > now ? entry.steps : 0;
    if (steps >= max) return false;
    if (!entry && this.runSteps.size >= MAX_TRACKED_RUNS) {
      for (const [id, run] of this.runSteps) if (run.until <= now) this.runSteps.delete(id);
      for (const id of this.runSteps.keys()) {
        if (this.runSteps.size < MAX_TRACKED_RUNS) break;
        this.runSteps.delete(id);
      }
    }
    this.runSteps.set(runId, { steps: steps + 1, until });
    return true;
  }

  /** `tag` keeps asks ("") and skill runs ("r") apart in the same map. */
  private take(
    tag: "" | "r",
    providerId: string,
    spaceId: string | undefined,
    perProvider: number,
    perSpace: number,
  ): boolean {
    const day = utcDay(this.now());
    this.prune(day);
    const providerKey = `${day}\0${tag}p\0${providerId}`;
    const spaceKey = spaceId ? `${day}\0${tag}s\0${spaceId}` : undefined;
    const providerCount = this.attempts.get(providerKey) ?? 0;
    const spaceCount = spaceKey ? (this.attempts.get(spaceKey) ?? 0) : 0;
    if (providerCount >= perProvider) return false;
    if (spaceKey && spaceCount >= perSpace) return false;
    this.attempts.set(providerKey, providerCount + 1);
    if (spaceKey) this.attempts.set(spaceKey, spaceCount + 1);
    return true;
  }

  recordUse(providerId: string, itemId?: string): void {
    const day = utcDay(this.now());
    const byDay = this.uses.get(providerId) ?? new Map<string, number>();
    byDay.set(day, (byDay.get(day) ?? 0) + 1);
    this.uses.set(providerId, byDay);
    if (itemId === undefined) return;
    const items = this.itemUses.get(providerId) ?? new Map<string, ByDay>();
    const itemByDay = items.get(itemId) ?? new Map<string, number>();
    itemByDay.set(day, (itemByDay.get(day) ?? 0) + 1);
    items.set(itemId, itemByDay);
    this.itemUses.set(providerId, items);
  }

  usesByDay(providerId: string, from: Date, to: Date): Record<string, number> {
    return inRange(this.uses.get(providerId), from, to);
  }

  /** { [itemId]: { [day]: count } } for the days in range; items with no uses there are left out. */
  usesByItem(providerId: string, from: Date, to: Date): Record<string, Record<string, number>> {
    const items: [string, Record<string, number>][] = [];
    for (const [itemId, byDay] of this.itemUses.get(providerId) ?? []) {
      const days = inRange(byDay, from, to);
      if (Object.keys(days).length) items.push([itemId, days]);
    }
    // fromEntries defines own properties, so any item id is a safe key.
    return Object.fromEntries(items);
  }

  /** Ceiling counts are only needed for today; use counts are kept for about 13 months. */
  private prune(today: string): void {
    for (const key of this.attempts.keys()) if (!key.startsWith(today)) this.attempts.delete(key);
    const cutoff = utcDay(this.now() - KEEP_DAYS * 86_400_000);
    const pruneDays = (byDay: ByDay) => {
      for (const day of byDay.keys()) if (day < cutoff) byDay.delete(day);
    };
    for (const byDay of this.uses.values()) pruneDays(byDay);
    for (const items of this.itemUses.values())
      for (const byDay of items.values()) pruneDays(byDay);
  }
}

function inRange(byDay: ByDay | undefined, from: Date, to: Date): Record<string, number> {
  const out: Record<string, number> = {};
  const first = utcDay(from.getTime());
  const last = utcDay(to.getTime());
  for (const [day, count] of byDay ?? []) if (day >= first && day <= last) out[day] = count;
  return out;
}
