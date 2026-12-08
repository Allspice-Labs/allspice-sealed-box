/**
 * The three kinds of provider content and their public facts.
 *
 * Shapes are checked structurally here (types, ids, dates, no unknown fields, so nothing rides
 * along unchecked). Size limits are reported by the content check (check.ts) as reason codes,
 * so a provider learns which limit they hit.
 *
 * guidance: { entries: [{ id, text, appliesWhen, updated }] }   (mirrors the provider guideline
 *           schema in Allspice's bots repo)
 * library:  { entries: [{ id, title, text, appliesWhen, tags, updated }] }   (a provider's
 *           internal knowledge: hundreds to thousands of entries)
 * skill:    { name, description, body }
 *
 * A library can also be changed by a delta, { upsert: [entries], remove: [ids] }, applied inside
 * the box to the previous sealed copy (src/content/library.ts).
 */
import type { ContentKind } from "../client/encrypt-for-box.ts";
import { BoxError } from "../errors.ts";

export type GuidanceEntry = { id: string; text: string; appliesWhen: string; updated: string };
export type Guidance = { entries: GuidanceEntry[] };
export type LibraryEntry = {
  id: string;
  title: string;
  text: string;
  appliesWhen: string;
  tags: string[];
  updated: string;
};
export type Library = { entries: LibraryEntry[] };
export type LibraryDelta = { upsert: LibraryEntry[]; remove: string[] };
export type Skill = { name: string; description: string; body: string };
export type Content =
  | { kind: "guidance"; value: Guidance }
  | { kind: "library"; value: Library }
  | { kind: "skill"; value: Skill };

export const LIMITS = {
  entries: 30,
  entryText: 500,
  appliesWhen: 500,
  skillName: 80,
  skillDescription: 300,
  skillBody: 40_000,
} as const;

export const LIBRARY_LIMITS = {
  entries: 5_000,
  title: 200,
  text: 8_000,
  appliesWhen: 1_000,
  tags: 10,
  tagLength: 40,
  /** All text fields of all entries together, in UTF-8 bytes. */
  totalBytes: 20_000_000,
} as const;

export const ENTRY_ID = /^[A-Za-z0-9_-]{1,64}$/;
const DATE = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/;
/** Tag characters; the tag length limit is reported by the content check. */
const TAG = /^[A-Za-z0-9 _-]+$/;
/** Structural cap well above the content limits, so a huge field fails fast instead of being scanned. */
const HARD_CAP = 50_000;
/** Structural caps for libraries, above the content limits for the same reason. */
const LIBRARY_HARD_ENTRIES = 10_000;
const HARD_TAGS = 50;
const HARD_TAG_LENGTH = 200;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((key) => own.includes(key));
}

function text(value: unknown): value is string {
  return typeof value === "string" && value.length <= HARD_CAP;
}

function parseLibraryEntry(entry: unknown): LibraryEntry {
  if (
    !isPlainObject(entry) ||
    !exactKeys(entry, ["id", "title", "text", "appliesWhen", "tags", "updated"]) ||
    typeof entry.id !== "string" ||
    !ENTRY_ID.test(entry.id) ||
    !text(entry.title) ||
    !text(entry.text) ||
    !text(entry.appliesWhen) ||
    !Array.isArray(entry.tags) ||
    entry.tags.length > HARD_TAGS ||
    !entry.tags.every(
      (tag) => typeof tag === "string" && tag.length <= HARD_TAG_LENGTH && TAG.test(tag),
    ) ||
    typeof entry.updated !== "string" ||
    !DATE.test(entry.updated)
  )
    throw new BoxError("bad_shape");
  return {
    id: entry.id,
    title: entry.title,
    text: entry.text,
    appliesWhen: entry.appliesWhen,
    tags: [...(entry.tags as string[])],
    updated: entry.updated,
  };
}

function parseLibraryEntries(entries: unknown[]): LibraryEntry[] {
  const seen = new Set<string>();
  return entries.map((raw) => {
    const entry = parseLibraryEntry(raw);
    if (seen.has(entry.id)) throw new BoxError("bad_shape");
    seen.add(entry.id);
    return entry;
  });
}

export function parseContent(kind: ContentKind, value: unknown): Content {
  if (!isPlainObject(value)) throw new BoxError("bad_shape");
  if (kind === "guidance") {
    if (!exactKeys(value, ["entries"]) || !Array.isArray(value.entries))
      throw new BoxError("bad_shape");
    if (value.entries.length === 0 || value.entries.length > 200) throw new BoxError("bad_shape");
    const seen = new Set<string>();
    const entries = value.entries.map((entry): GuidanceEntry => {
      if (
        !isPlainObject(entry) ||
        !exactKeys(entry, ["id", "text", "appliesWhen", "updated"]) ||
        typeof entry.id !== "string" ||
        !ENTRY_ID.test(entry.id) ||
        seen.has(entry.id) ||
        !text(entry.text) ||
        !text(entry.appliesWhen) ||
        typeof entry.updated !== "string" ||
        !DATE.test(entry.updated)
      )
        throw new BoxError("bad_shape");
      seen.add(entry.id);
      return {
        id: entry.id,
        text: entry.text,
        appliesWhen: entry.appliesWhen,
        updated: entry.updated,
      };
    });
    return { kind, value: { entries } };
  }
  if (kind === "library") {
    if (!exactKeys(value, ["entries"]) || !Array.isArray(value.entries))
      throw new BoxError("bad_shape");
    if (value.entries.length === 0 || value.entries.length > LIBRARY_HARD_ENTRIES)
      throw new BoxError("bad_shape");
    return { kind, value: { entries: parseLibraryEntries(value.entries) } };
  }
  if (
    !exactKeys(value, ["name", "description", "body"]) ||
    !text(value.name) ||
    !text(value.description) ||
    !text(value.body)
  )
    throw new BoxError("bad_shape");
  return { kind, value: { name: value.name, description: value.description, body: value.body } };
}

/** A library delta: entries to add or replace (by id), and ids to remove. */
export function parseDelta(value: unknown): LibraryDelta {
  if (
    !isPlainObject(value) ||
    !exactKeys(value, ["upsert", "remove"]) ||
    !Array.isArray(value.upsert) ||
    !Array.isArray(value.remove) ||
    value.upsert.length > LIBRARY_HARD_ENTRIES ||
    value.remove.length > LIBRARY_HARD_ENTRIES ||
    value.upsert.length + value.remove.length === 0
  )
    throw new BoxError("bad_shape");
  const upsert = parseLibraryEntries(value.upsert);
  const upserted = new Set(upsert.map((entry) => entry.id));
  const removed = new Set<string>();
  for (const id of value.remove) {
    if (typeof id !== "string" || !ENTRY_ID.test(id) || removed.has(id) || upserted.has(id))
      throw new BoxError("bad_shape");
    removed.add(id);
  }
  return { upsert, remove: [...removed] };
}

/**
 * The only things about the content the box ever reveals: for guidance and libraries, how many
 * entries and their ids (the provider chose them as labels); for a skill, its name and
 * description, which the bots need to know when to ask for it. A library's titles and tags are
 * sealed like its text. (The box adds a library's `searchIndex` when it seals it.)
 */
export function publicFacts(content: Content) {
  return content.kind === "skill"
    ? { name: content.value.name, description: content.value.description }
    : {
        count: content.value.entries.length,
        entryIds: content.value.entries.map((entry) => entry.id),
      };
}
