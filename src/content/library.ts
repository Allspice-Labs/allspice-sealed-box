/**
 * A library as it is sealed: the entries, plus their search embeddings, all inside the sealed
 * copy (src/crypto/sealed.ts), so titles, tags and embeddings are as private as the text.
 *
 *   { entries: [...], embeddings: { model, dimensions, byId: { <entry id>: <int8 vector> } } | null }
 *
 * `byId` is built with Object.fromEntries and read with Object.hasOwn, so any entry id is safe as
 * a key. It may lack some entries (their embeddings could not be made); search then uses keywords
 * only until a later seal fills them in. The public fact `searchIndex` says which:
 * "full" when every entry has a vector, otherwise "keywords".
 *
 * Deltas: a provider changes a sealed library by sending { upsert, remove } with the previous
 * sealed copy as `base`. The box opens the base, applies the delta here, checks the result and
 * seals a new version. Providers never read entries back.
 */
import { BoxError } from "../errors.ts";
import { decodeVector, type VectorIndex } from "./search.ts";
import { type Library, type LibraryDelta, type LibraryEntry, parseContent } from "./shapes.ts";

export type SealedEmbeddings = {
  model: string;
  dimensions: number;
  byId: Record<string, string>;
};

export type SealedLibrary = { entries: LibraryEntry[]; embeddings: SealedEmbeddings | null };

export type SearchIndexFact = "full" | "keywords";

const MODEL = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const MAX_DIMENSIONS = 3072;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Reads an opened sealed library; anything unexpected means the copy cannot be used. */
export function parseSealedLibrary(value: unknown): {
  library: Library;
  vectors: VectorIndex | null;
} {
  if (
    !isPlainObject(value) ||
    Object.keys(value).length !== 2 ||
    !("entries" in value) ||
    !("embeddings" in value)
  )
    throw new BoxError("cannot_open");
  let library: Library;
  try {
    const content = parseContent("library", { entries: value.entries });
    if (content.kind !== "library") throw new BoxError("cannot_open");
    library = content.value;
  } catch {
    throw new BoxError("cannot_open");
  }
  const raw = value.embeddings;
  if (raw === null) return { library, vectors: null };
  if (
    !isPlainObject(raw) ||
    typeof raw.model !== "string" ||
    !MODEL.test(raw.model) ||
    typeof raw.dimensions !== "number" ||
    !Number.isInteger(raw.dimensions) ||
    raw.dimensions < 1 ||
    raw.dimensions > MAX_DIMENSIONS ||
    !isPlainObject(raw.byId)
  )
    throw new BoxError("cannot_open");
  const byId = raw.byId;
  const dimensions = raw.dimensions;
  const vectors = library.entries.map((entry) => {
    // Own properties only: an entry id such as "__proto__" must not reach Object.prototype.
    if (!Object.hasOwn(byId, entry.id)) return null;
    const text = byId[entry.id];
    if (typeof text !== "string") throw new BoxError("cannot_open");
    const vector = decodeVector(text, dimensions);
    if (!vector) throw new BoxError("cannot_open");
    return vector;
  });
  return { library, vectors: { model: raw.model, dimensions, vectors } };
}

/** Applies a delta: replaced entries keep their place, new ones go at the end. */
export function applyDelta(base: Library, delta: LibraryDelta): Library {
  const ids = new Set(base.entries.map((entry) => entry.id));
  // Removing an entry that is not there is a mistake in the provider's delta; say so.
  if (delta.remove.some((id) => !ids.has(id))) throw new BoxError("bad_shape");
  const removed = new Set(delta.remove);
  const upserts = new Map(delta.upsert.map((entry) => [entry.id, entry]));
  const entries: LibraryEntry[] = [];
  for (const entry of base.entries) {
    if (removed.has(entry.id)) continue;
    const replacement = upserts.get(entry.id);
    entries.push(replacement ?? entry);
    upserts.delete(entry.id);
  }
  entries.push(...upserts.values());
  if (entries.length === 0) throw new BoxError("bad_shape");
  return { entries };
}

/** The text an entry's embedding is made from: title, appliesWhen, tags and text. */
export function embeddingText(entry: LibraryEntry): string {
  return [entry.title, entry.appliesWhen, entry.tags.join(", "), entry.text].join("\n");
}

export function searchIndexFact(
  entries: LibraryEntry[],
  embeddings: SealedEmbeddings | null,
): SearchIndexFact {
  return embeddings !== null && entries.every((entry) => Object.hasOwn(embeddings.byId, entry.id))
    ? "full"
    : "keywords";
}
