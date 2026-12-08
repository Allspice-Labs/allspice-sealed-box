/**
 * Opened content (guidance, libraries, skills), kept in memory only, for at most five minutes
 * after it was opened (not renewed by use), so a burst of questions or the steps of a skill run
 * cost one Cloud KMS call. Nothing here is ever written to disk: the box has no disk writes at
 * all, and Confidential Space encrypts its memory.
 *
 * Libraries can be large (up to 20 MB of text), so the cache also has a memory budget: past it,
 * the oldest items are dropped first. A dropped item is opened again on its next use.
 */

import type { ScreenIndex } from "../content/screen.ts";
import type { LibrarySearch, VectorIndex } from "../content/search.ts";
import type { GuidanceEntry, Library, Skill } from "../content/shapes.ts";

export const CACHE_TTL_MS = 5 * 60 * 1000;
const MAX_ITEMS = 500;
/** Rough budget for everything opened at once (the VM has 8 GB). */
const MAX_BYTES = 1024 * 1024 * 1024;

export type OpenedGuidance = { kind: "guidance"; entries: GuidanceEntry[]; index: ScreenIndex };
/** A library keeps its vectors as sealed (for reuse by a delta) and its search structures. */
export type OpenedLibrary = {
  kind: "library";
  library: Library;
  vectors: VectorIndex | null;
  search: LibrarySearch;
};
export type OpenedSkill = { kind: "skill"; skill: Skill; index: ScreenIndex };
export type Opened = OpenedGuidance | OpenedLibrary | OpenedSkill;

export class OpenedCache {
  private readonly items = new Map<string, { value: Opened; expires: number; bytes: number }>();
  private readonly now: () => number;
  private bytes = 0;

  constructor(now: () => number = Date.now) {
    this.now = now;
  }

  get(key: string): Opened | undefined {
    const item = this.items.get(key);
    if (!item) return undefined;
    if (item.expires <= this.now()) {
      this.delete(key);
      return undefined;
    }
    return item.value;
  }

  /** `bytes` is the caller's estimate of the item's memory. */
  set(key: string, value: Opened, bytes = 0): void {
    this.sweep();
    this.delete(key);
    while (
      this.items.size > 0 &&
      (this.items.size >= MAX_ITEMS || this.bytes + bytes > MAX_BYTES)
    ) {
      const oldest = this.items.keys().next().value;
      if (oldest === undefined) break;
      this.delete(oldest);
    }
    this.items.set(key, { value, expires: this.now() + CACHE_TTL_MS, bytes });
    this.bytes += bytes;
  }

  private delete(key: string): void {
    const item = this.items.get(key);
    if (!item) return;
    this.items.delete(key);
    this.bytes -= item.bytes;
  }

  /** Drops expired items so their content becomes unreachable promptly. */
  sweep(): number {
    const now = this.now();
    let dropped = 0;
    for (const [key, item] of this.items) {
      if (item.expires <= now) {
        this.delete(key);
        dropped += 1;
      }
    }
    return dropped;
  }

  get size(): number {
    return this.items.size;
  }
}
