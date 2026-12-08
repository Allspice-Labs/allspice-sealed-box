/**
 * Finds the library entries relevant to a question, inside the box, with no search service:
 *
 *  1. BM25 over each entry's title, appliesWhen, tags and text (title and appliesWhen count
 *     double, as `appliesWhen` does for guidance in select.ts);
 *  2. cosine similarity between the question's embedding and each entry's embedding, when the
 *     library was sealed with a full search index;
 *  3. the two rankings combined by reciprocal rank fusion (each list adds 1 / (60 + rank)), and
 *     the top eight entries kept.
 *
 * Entry embeddings are made inside the box when a library is sealed and stored inside the sealed
 * copy, so they are as private as the text. They are kept as unit vectors quantised to int8
 * (one byte per dimension, base64url), which keeps a 5,000-entry index to a few megabytes.
 */
import { fromBase64Url, toBase64Url } from "../client/encrypt-for-box.ts";
import { termList } from "./select.ts";
import type { LibraryEntry } from "./shapes.ts";

export const MAX_ENTRIES_PER_LIBRARY_ANSWER = 8;
/**
 * Below this cosine an entry is not a semantic match at all. Raise it if
 * unrelated entries reach the model.
 */
export const MIN_COSINE = 0.55;
/** At most this many entries come from the cosine list before fusion. */
const COSINE_CANDIDATES = 50;
const RRF_K = 60;
const K1 = 1.2;
const B = 0.75;
/** Customer facts help a little, as in select.ts, but never outweigh the question. */
const FACT_WEIGHT = 0.25;

export type Bm25Index = {
  /** term -> flat [entry index, term frequency, entry index, term frequency, ...] */
  postings: Map<string, number[]>;
  lengths: Float64Array;
  averageLength: number;
};

export type VectorIndex = {
  model: string;
  dimensions: number;
  /** One per entry, in entry order; null where the entry has no vector. */
  vectors: (Int8Array | null)[];
};

export type LibrarySearch = {
  entries: LibraryEntry[];
  bm25: Bm25Index;
  /** Present only when every entry has a vector (searchIndex "full"). */
  vectors: (VectorIndex & { norms: Float64Array }) | null;
};

export function bm25Index(entries: LibraryEntry[]): Bm25Index {
  const postings = new Map<string, number[]>();
  const lengths = new Float64Array(entries.length);
  let total = 0;
  entries.forEach((entry, index) => {
    const counts = new Map<string, number>();
    let length = 0;
    const add = (text: string, weight: number) => {
      for (const term of termList(text)) {
        counts.set(term, (counts.get(term) ?? 0) + weight);
        length += weight;
      }
    };
    add(entry.title, 2);
    add(entry.appliesWhen, 2);
    add(entry.tags.join(" "), 1);
    add(entry.text, 1);
    lengths[index] = length;
    total += length;
    for (const [term, count] of counts) {
      const list = postings.get(term);
      if (list) list.push(index, count);
      else postings.set(term, [index, count]);
    }
  });
  return { postings, lengths, averageLength: entries.length ? total / entries.length : 0 };
}

/** BM25 score per entry index, for entries that match at least one query term. */
export function bm25Scores(index: Bm25Index, query: Map<string, number>): Map<number, number> {
  const scores = new Map<number, number>();
  const n = index.lengths.length;
  const average = index.averageLength || 1;
  for (const [term, weight] of query) {
    const list = index.postings.get(term);
    if (!list) continue;
    const df = list.length / 2;
    const idf = Math.log(1 + (n - df + 0.5) / (df + 0.5));
    for (let i = 0; i < list.length; i += 2) {
      const entry = list[i] as number;
      const tf = list[i + 1] as number;
      const norm = 1 - B + (B * (index.lengths[entry] as number)) / average;
      const score = (weight * idf * (tf * (K1 + 1))) / (tf + K1 * norm);
      scores.set(entry, (scores.get(entry) ?? 0) + score);
    }
  }
  return scores;
}

function unit(values: readonly number[]): number[] | null {
  let sum = 0;
  for (const value of values) {
    if (!Number.isFinite(value)) return null;
    sum += value * value;
  }
  if (sum === 0) return null;
  const norm = Math.sqrt(sum);
  return values.map((value) => value / norm);
}

/** A vector as stored in a sealed library: unit length, int8, base64url. */
export function encodeVector(values: readonly number[]): string | null {
  const scaled = unit(values);
  if (!scaled) return null;
  const bytes = new Int8Array(scaled.length);
  for (let i = 0; i < scaled.length; i += 1)
    bytes[i] = Math.max(-127, Math.min(127, Math.round((scaled[i] as number) * 127)));
  return toBase64Url(new Uint8Array(bytes.buffer));
}

export function encodeInt8(vector: Int8Array): string {
  return toBase64Url(new Uint8Array(vector.buffer, vector.byteOffset, vector.byteLength));
}

export function decodeVector(text: string, dimensions: number): Int8Array | null {
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = fromBase64Url(text);
  } catch {
    return null;
  }
  return bytes.length === dimensions ? new Int8Array(bytes.buffer) : null;
}

function norm(vector: Int8Array): number {
  let sum = 0;
  for (const value of vector) sum += value * value;
  return Math.sqrt(sum);
}

/** The search structures for an opened library; built once and cached with it. */
export function librarySearch(entries: LibraryEntry[], vectors: VectorIndex | null): LibrarySearch {
  const full =
    vectors !== null &&
    vectors.vectors.length === entries.length &&
    vectors.vectors.every((vector) => vector !== null);
  return {
    entries,
    bm25: bm25Index(entries),
    vectors: full
      ? {
          ...vectors,
          norms: Float64Array.from(vectors.vectors, (vector) => (vector ? norm(vector) : 0)),
        }
      : null,
  };
}

function cosineRanking(search: LibrarySearch, queryVector: readonly number[]): number[] {
  const index = search.vectors;
  if (!index || queryVector.length !== index.dimensions) return [];
  const query = unit(queryVector);
  if (!query) return [];
  const scored: { entry: number; score: number }[] = [];
  index.vectors.forEach((vector, entry) => {
    const length = index.norms[entry] as number;
    if (!vector || length === 0) return;
    let dot = 0;
    for (let i = 0; i < vector.length; i += 1) dot += (query[i] as number) * (vector[i] as number);
    const score = dot / length;
    if (score >= MIN_COSINE) scored.push({ entry, score });
  });
  return scored
    .sort((a, b) => b.score - a.score || a.entry - b.entry)
    .slice(0, COSINE_CANDIDATES)
    .map((item) => item.entry);
}

/**
 * The entries to give the model for a question: BM25 and cosine rankings fused by rank, top
 * eight. `queryVector` is the question's embedding, or null for keywords only.
 */
export function hybridSearch(
  search: LibrarySearch,
  question: string,
  facts: Record<string, string> = {},
  queryVector: readonly number[] | null = null,
): LibraryEntry[] {
  const query = new Map<string, number>();
  for (const term of termList(question)) query.set(term, 1);
  for (const term of termList(Object.values(facts).join(" ")))
    if (!query.has(term)) query.set(term, FACT_WEIGHT);

  const keyword = [...bm25Scores(search.bm25, query)]
    .filter(([, score]) => score > 0)
    .sort((a, b) => b[1] - a[1] || a[0] - b[0])
    .map(([entry]) => entry);
  const semantic = queryVector ? cosineRanking(search, queryVector) : [];

  const fused = new Map<number, number>();
  for (const ranking of [keyword, semantic])
    ranking.forEach((entry, rank) => {
      fused.set(entry, (fused.get(entry) ?? 0) + 1 / (RRF_K + rank + 1));
    });
  return [...fused]
    .sort((a, b) => b[1] - a[1] || a[0] - b[0])
    .slice(0, MAX_ENTRIES_PER_LIBRARY_ANSWER)
    .map(([entry]) => search.entries[entry] as LibraryEntry);
}
