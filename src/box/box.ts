/**
 * What the box does, route by route, independent of HTTP (src/http/server.ts maps requests here).
 *
 * The promise, in code terms:
 *  - No route returns provider content. `seal` returns a sealed copy, a pass/fail with reason
 *    codes and public facts; `ask` returns a screened answer written by the model; `skillRun`
 *    returns tool calls (screened) and a screened output written by the model; `receipt`
 *    returns counts and key-rule changes.
 *  - Opened content stays in this process's memory (OpenedCache, five minutes at most) and goes
 *    out only inside requests to Vertex AI (src/adapters/gcp/vertex.ts): prompts, and for
 *    libraries the embedding requests made when they are sealed.
 *  - A provider's content is sealed only under that provider's own key (config.ts,
 *    providerKeyName), whose rule receipts report on.
 */
import { createHash } from "node:crypto";
import type { ContentKind } from "../client/encrypt-for-box.ts";
import {
  DEFAULT_SKILL_RUN_STATE_TTL_HOURS,
  type Limits,
  MAX_SKILL_RUN_STATE_TTL_HOURS,
  PROVIDER_ID,
  providerKeyName,
} from "../config.ts";
import { checkContent } from "../content/check.ts";
import {
  applyDelta,
  embeddingText,
  MAX_DIMENSIONS,
  parseSealedLibrary,
  type SealedEmbeddings,
  searchIndexFact,
} from "../content/library.ts";
import {
  rewritePrompt,
  skillRewritePrompt,
  skillSystemPrompt,
  skillTaskPrompt,
  systemPrompt,
  userPrompt,
} from "../content/prompt.ts";
import {
  type ScreenIndex,
  screenAnswer,
  screenIndex,
  screenIndexOf,
  screenToolInput,
} from "../content/screen.ts";
import { encodeInt8, encodeVector, hybridSearch, librarySearch } from "../content/search.ts";
import { selectEntries } from "../content/select.ts";
import {
  type Content,
  type GuidanceEntry,
  type Library,
  type LibraryEntry,
  parseContent,
  parseDelta,
  publicFacts,
} from "../content/shapes.ts";
import {
  type BoxKeys,
  generateBoxKeys,
  openEnvelope,
  signReceiptPayload,
  signReceiptPayloadMlDsa,
} from "../crypto/box-keys.ts";
import { type CallerClaims, type Purpose, verifyCallerToken } from "../crypto/caller-token.ts";
import { MAX_STATE_CHARS, type RunKey, RunStates } from "../crypto/run-state.ts";
import {
  MAX_SEALED_CHARS,
  MAX_SEALED_LIBRARY_CHARS,
  openSealed,
  parseSealedCopy,
  type SealedCopy,
  seal,
  VERSION_ID,
} from "../crypto/sealed.ts";
import { BoxError } from "../errors.ts";
import { log } from "../log.ts";
import type { Adapters, KeyRuleChange, ToolSpec, Turn } from "../ports.ts";
import {
  type Opened,
  OpenedCache,
  type OpenedGuidance,
  type OpenedLibrary,
  type OpenedSkill,
} from "./cache.ts";
import { Counters } from "./counters.ts";

/**
 * Audience of the attestation token in /v1/identity: a custom audience (at most 512 bytes, not
 * https://sts.googleapis.com).
 * https://docs.cloud.google.com/confidential-computing/confidential-space/docs/connect-external-resources
 */
export const IDENTITY_AUDIENCE = "allspice-sealed-box";
const ATTESTATION_REFRESH_MS = 30 * 60 * 1000;
const MAX_RECEIPT_DAYS = 400;

/** Skill runs: at most this many model steps, counted inside the state. */
export const MAX_SKILL_STEPS = 20;
/**
 * Resumed steps the box takes for one run in one process, whichever of the run's states they
 * resume: room for retries of the same state (a normal run resumes at most 19 times), but a
 * state replayed over and over cannot buy model calls past the run ceilings.
 */
export const MAX_RESUMED_STEPS_PER_RUN = 2 * MAX_SKILL_STEPS;
const MAX_TOOLS = 40;
const MAX_CALLS_PER_STEP = 20;
const MAX_TOOL_OUTPUT = 50_000;
const MAX_TOOL_SCHEMA_CHARS = 20_000;
const MAX_TOOL_DESCRIPTION = 2_000;
/** Gemini's function name rule: a letter or underscore, then letters, digits, _ . -, up to 64. */
const TOOL_NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;

export type BoxOptions = {
  adapters: Adapters;
  callerPublicKey: CryptoKey;
  /**
   * 0.4.0: the API's ML-DSA-65 public key (CALLER_MLDSA_PUBLIC_KEY). When given, every caller
   * token must also carry a valid ML-DSA-65 signature.
   */
  callerMldsaPublicKey?: CryptoKey | null;
  limits: Limits;
  boxVersion: string;
  now?: () => number;
  keys?: BoxKeys;
  /** How long a skill run's state can be resumed, from its first step (SKILL_RUN_STATE_TTL_HOURS). */
  skillRunStateTtlHours?: number;
};

export type Json = Record<string, unknown>;

const isObject = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function str(value: unknown, pattern: RegExp): string {
  if (typeof value !== "string" || !pattern.test(value)) throw new BoxError("bad_request");
  return value;
}

function boundedText(value: unknown, max: number): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > max)
    throw new BoxError("bad_request");
  return value;
}

/** Display name of the provider, used in the prompt: letters, digits, spaces and a little punctuation. */
const PROVIDER_NAME = /^[\p{L}\p{N}][\p{L}\p{N} .&'’,()-]{0,79}$/u;
const FACT_KEY = /^[A-Za-z0-9_ -]{1,40}$/;
/** A library or skill id, chosen by Allspice's API: used for counting and on receipts. */
const ITEM_ID = /^[A-Za-z0-9_-]{1,64}$/;

function optionalItemId(value: unknown): string | undefined {
  return value === undefined ? undefined : str(value, ITEM_ID);
}

function parseFacts(value: unknown): Record<string, string> {
  if (value === undefined) return {};
  if (!isObject(value) || Object.keys(value).length > 10) throw new BoxError("bad_request");
  const out: Record<string, string> = {};
  for (const [key, fact] of Object.entries(value)) {
    if (!FACT_KEY.test(key) || typeof fact !== "string" || fact.length > 200)
      throw new BoxError("bad_request");
    out[key] = fact;
  }
  return out;
}

function exactKeys(value: Json, keys: string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((key) => own.includes(key));
}

/** The tools the bot offers a skill run: `[{ name, description, inputSchema }]`, at most 40. */
function parseTools(value: unknown): ToolSpec[] {
  if (!Array.isArray(value) || value.length > MAX_TOOLS) throw new BoxError("bad_request");
  const names = new Set<string>();
  return value.map((tool) => {
    if (
      !isObject(tool) ||
      !exactKeys(tool, ["name", "description", "inputSchema"]) ||
      typeof tool.name !== "string" ||
      !TOOL_NAME.test(tool.name) ||
      names.has(tool.name) ||
      typeof tool.description !== "string" ||
      tool.description.length > MAX_TOOL_DESCRIPTION ||
      !isObject(tool.inputSchema) ||
      JSON.stringify(tool.inputSchema).length > MAX_TOOL_SCHEMA_CHARS
    )
      throw new BoxError("bad_request");
    names.add(tool.name);
    return { name: tool.name, description: tool.description, inputSchema: tool.inputSchema };
  });
}

/** A call the box handed out and is waiting on. `id` is the box's, `modelCallId` the model's. */
type PendingCall = { id: string; name: string; modelCallId?: string };

/**
 * What a skill run's `state` holds (sealed under the provider's key, src/crypto/run-state.ts).
 * Never the skill's text. Every field from providerId to runId is checked at every step.
 */
type RunState = {
  v: 2;
  providerId: string;
  itemId: string;
  versionId: string;
  /** Hash of the sealed copy the run started with: a state only continues the same skill. */
  sealedHash: string;
  /** The first step's caller token's spaceId and runId (null when it carried none). */
  spaceId: string | null;
  runId: string | null;
  /** Model steps taken so far: replaying an older state only repeats its steps. */
  step: number;
  /** Absolute expiry (ms), set at the first step and never extended. */
  expires: number;
  turns: Turn[];
  pending: PendingCall[];
};

const nullableString = (value: unknown) => value === null || typeof value === "string";

function isRunState(value: unknown): value is RunState {
  return (
    isObject(value) &&
    value.v === 2 &&
    typeof value.providerId === "string" &&
    typeof value.itemId === "string" &&
    typeof value.versionId === "string" &&
    typeof value.sealedHash === "string" &&
    nullableString(value.spaceId) &&
    nullableString(value.runId) &&
    Number.isInteger(value.step) &&
    typeof value.expires === "number" &&
    Array.isArray(value.turns) &&
    Array.isArray(value.pending)
  );
}

/** Answers the calls the run is waiting on, in the order the model made them. */
function parseToolResults(value: unknown, pending: PendingCall[]): Turn {
  if (!Array.isArray(value) || value.length !== pending.length) throw new BoxError("bad_request");
  const byId = new Map<string, { output: string; isError: boolean }>();
  for (const result of value) {
    if (
      !isObject(result) ||
      !exactKeys(result, ["id", "output", "isError"]) ||
      typeof result.id !== "string" ||
      byId.has(result.id) ||
      typeof result.output !== "string" ||
      result.output.length > MAX_TOOL_OUTPUT ||
      typeof result.isError !== "boolean"
    )
      throw new BoxError("bad_request");
    byId.set(result.id, { output: result.output, isError: result.isError });
  }
  return {
    role: "tool",
    results: pending.map((call) => {
      const result = byId.get(call.id);
      if (!result) throw new BoxError("bad_request");
      return {
        name: call.name,
        ...(call.modelCallId ? { modelCallId: call.modelCallId } : {}),
        ...result,
      };
    }),
  };
}

/** The digest a sealed copy is cached and referred to by (src/client/sealed-ref.ts, sealedDigest). */
function sealedHash(sealed: SealedCopy): string {
  return createHash("sha256")
    .update(sealed.wrappedDek)
    .update("\0")
    .update(sealed.ciphertext)
    .digest("base64url");
}

const DIGEST = /^[A-Za-z0-9_-]{43}$/;

/** Where a call's content comes from: the sealed copy itself, or a reference to an opened one. */
type Source = { digest: string; sealed: SealedCopy } | { digest: string; sealed: null };

/**
 * Reads `sealed` or `sealedRef: { versionId, digest }` (exactly one). A reference names the same
 * version as the body. A full copy must be under the provider's own key; a reference can only
 * reach content opened from such a copy, because the cache key holds the provider and version.
 */
function parseSource(body: Json, providerId: string, versionId: string, maxChars: number): Source {
  if (body.sealedRef !== undefined) {
    const ref = body.sealedRef;
    if (
      body.sealed !== undefined ||
      !isObject(ref) ||
      !exactKeys(ref, ["versionId", "digest"]) ||
      ref.versionId !== versionId ||
      typeof ref.digest !== "string" ||
      !DIGEST.test(ref.digest)
    )
      throw new BoxError("bad_request");
    return { digest: ref.digest, sealed: null };
  }
  const sealed = parseSealedCopy(body.sealed, maxChars);
  if (sealed.keyName !== providerKeyName(providerId)) throw new BoxError("wrong_key");
  return { digest: sealedHash(sealed), sealed };
}

/** The full copy of a source; only called when no opened content was found by reference. */
function sealedOf(source: Source): SealedCopy {
  if (!source.sealed) throw new BoxError("internal");
  return source.sealed;
}

/** The answer to a reference the box no longer (or never) had open: send `sealed` once. */
export type NeedSealed = { needSealed: true };

export type AskResult =
  | { answer: string; usedEntryIds: string[]; screened: true }
  | { refused: "ceiling" | "no_match" | "model_declined" | "screened" }
  | NeedSealed;

export type SkillRunResult =
  | {
      status: "tool_calls";
      calls: { id: string; name: string; input: Record<string, unknown> }[];
      state: string;
    }
  | { status: "done"; output: string; screened: true }
  | { refused: "ceiling" | "screened" | "model_declined" | "expired" | "too_many_steps" }
  | NeedSealed;

export class Box {
  readonly keys: BoxKeys;
  readonly counters: Counters;
  readonly cache: OpenedCache;
  private readonly adapters: Adapters;
  private readonly callerPublicKey: CryptoKey;
  private readonly callerMldsaPublicKey: CryptoKey | null;
  private readonly boxVersion: string;
  private readonly now: () => number;
  private readonly runStates: RunStates;
  private readonly stateTtlMs: number;
  private attestation: { token: string | null; at: number } | undefined;

  private constructor(options: BoxOptions & { keys: BoxKeys }) {
    this.adapters = options.adapters;
    this.callerPublicKey = options.callerPublicKey;
    this.callerMldsaPublicKey = options.callerMldsaPublicKey ?? null;
    this.boxVersion = options.boxVersion;
    this.now = options.now ?? Date.now;
    this.keys = options.keys;
    this.counters = new Counters(options.limits, this.now);
    this.cache = new OpenedCache(this.now);
    this.runStates = new RunStates(options.adapters.keys, this.now);
    const hours = options.skillRunStateTtlHours ?? DEFAULT_SKILL_RUN_STATE_TTL_HOURS;
    if (!(hours > 0 && hours <= MAX_SKILL_RUN_STATE_TTL_HOURS))
      throw new Error("skillRunStateTtlHours is out of range");
    this.stateTtlMs = hours * 3_600_000;
  }

  static async create(options: BoxOptions): Promise<Box> {
    return new Box({ ...options, keys: options.keys ?? (await generateBoxKeys()) });
  }

  private authorize(
    token: string | undefined,
    purpose: Purpose,
    providerId: string,
    itemId?: string,
  ): Promise<CallerClaims> {
    return verifyCallerToken(
      this.callerPublicKey,
      token,
      { purpose, providerId, itemId },
      new Date(this.now()),
      this.callerMldsaPublicKey,
    );
  }

  /** GET /v1/identity: who this box is. Public keys only, plus Google's attestation of the image. */
  async identity() {
    if (!this.attestation || this.now() - this.attestation.at > ATTESTATION_REFRESH_MS) {
      let token: string | null = null;
      try {
        token = await this.adapters.attestor.token(IDENTITY_AUDIENCE, this.keys.nonces);
      } catch {
        log("identity", { code: "attestation_unavailable" });
      }
      this.attestation = { token, at: this.now() };
    }
    return {
      boxVersion: this.boxVersion,
      imageDigest: await this.adapters.attestor.imageDigest().catch(() => null),
      dropKey: {
        alg: "ECDH-ES+HKDF-SHA256+A256GCM",
        kid: this.keys.drop.kid,
        jwk: this.keys.drop.jwk,
        // 0.3.0: version 2 uploads are encrypted to this and the P-256 key together.
        hybrid: this.keys.kem.hybrid,
      },
      // 0.4.0: `mldsa`, the post-quantum half; receipts carry a signature from each.
      receiptKey: {
        alg: "Ed25519",
        jwk: this.keys.receipt.jwk,
        mldsa: this.keys.receipt.mldsa.publicKey,
      },
      // 0.3.0: the key the box's TLS listener presents; Allspice's API pins it. ML-DSA-65 from 0.4.0.
      tlsKey: { alg: this.keys.tls.alg, spkiSha256: this.keys.tls.spkiSha256 },
      attestation: this.attestation.token,
    };
  }

  /** POST /v1/seal: open an upload, check it, seal it under the provider's key. */
  async seal(token: string | undefined, body: unknown) {
    if (!isObject(body)) throw new BoxError("bad_request");
    const providerId = str(body.providerId, PROVIDER_ID);
    await this.authorize(token, "seal", providerId, optionalItemId(body.itemId));
    const versionId = str(body.versionId, VERSION_ID);
    if (body.kind !== "guidance" && body.kind !== "skill" && body.kind !== "library")
      throw new BoxError("bad_request");
    const kind: ContentKind = body.kind;
    const keyName = providerKeyName(providerId);
    if (body.keyName !== keyName) throw new BoxError("wrong_key");
    if (kind === "library") return this.sealLibrary(providerId, versionId, keyName, body);

    const content = parseContent(
      kind,
      await openEnvelope(this.keys, body.envelope, providerId, kind),
    );
    const check = checkContent(content);
    const facts = publicFacts(content);
    // Content that fails the check is not sealed: there is nothing for Allspice to store.
    const sealed = check.pass
      ? await seal(this.adapters.keys, keyName, { providerId, kind, versionId }, content.value)
      : null;
    log("seal", { providerId, versionId, kind, pass: check.pass, count: check.reasons.length });
    return { sealed, check, facts };
  }

  /**
   * A library seal: a whole library, or (with `base` and `baseVersionId`) a delta applied to the
   * previous sealed copy. The result is checked whole, then sealed with its search embeddings.
   */
  private async sealLibrary(providerId: string, versionId: string, keyName: string, body: Json) {
    let library: Library;
    let base: OpenedLibrary | undefined;
    if (body.base !== undefined) {
      const baseVersionId = str(body.baseVersionId, VERSION_ID);
      const baseSealed = parseSealedCopy(body.base, MAX_SEALED_LIBRARY_CHARS);
      if (baseSealed.keyName !== keyName) throw new BoxError("wrong_key");
      const delta = parseDelta(
        await openEnvelope(this.keys, body.envelope, providerId, "library-delta"),
      );
      base = await this.openLibrary(providerId, baseVersionId, baseSealed);
      library = applyDelta(base.library, delta);
    } else {
      const parsed = parseContent(
        "library",
        await openEnvelope(this.keys, body.envelope, providerId, "library"),
      );
      if (parsed.kind !== "library") throw new BoxError("bad_shape");
      library = parsed.value;
    }
    const content: Content = { kind: "library", value: library };
    const check = checkContent(content);
    const facts = publicFacts(content);
    const ids = { providerId, versionId, kind: "library", ...(base ? { mode: "delta" } : {}) };
    if (!check.pass) {
      // Failing content is neither embedded nor sealed.
      log("seal", { ...ids, pass: false, count: check.reasons.length });
      return { sealed: null, check, facts };
    }
    const embeddings = await this.embedLibrary(library.entries, base);
    const searchIndex = searchIndexFact(library.entries, embeddings);
    const sealed = await seal(
      this.adapters.keys,
      keyName,
      { providerId, kind: "library", versionId },
      { entries: library.entries, embeddings },
    );
    log("seal", {
      ...ids,
      pass: true,
      count: 0,
      entries: library.entries.length,
      searchIndex,
    });
    return { sealed, check, facts: { ...facts, searchIndex } };
  }

  /**
   * One embedding per entry, made inside the box with Vertex. A delta reuses the base's vector
   * for every entry whose title, appliesWhen, tags and text did not change (same embedding
   * model). Entries whose embedding cannot be made are left without one; `null` when none has.
   */
  private async embedLibrary(
    entries: LibraryEntry[],
    base: OpenedLibrary | undefined,
  ): Promise<SealedEmbeddings | null> {
    const model = this.adapters.model.embeddingModel;
    const reusable = base?.vectors?.model === model ? base.vectors : null;
    const baseIndex = new Map(base?.library.entries.map((entry, index) => [entry.id, index]));
    const reused: [string, string][] = [];
    const missing: LibraryEntry[] = [];
    for (const entry of entries) {
      const index = baseIndex.get(entry.id);
      const before = index === undefined ? undefined : base?.library.entries[index];
      const vector = index === undefined ? null : reusable?.vectors[index];
      if (vector && before && embeddingText(before) === embeddingText(entry))
        reused.push([entry.id, encodeInt8(vector)]);
      else missing.push(entry);
    }
    const fresh: [string, number[]][] = [];
    if (missing.length) {
      const result = await this.adapters.model.embed(missing.map(embeddingText), "document");
      if (result.model === model)
        missing.forEach((entry, index) => {
          const values = result.vectors[index];
          if (values && values.length <= MAX_DIMENSIONS) fresh.push([entry.id, values]);
        });
    }
    let dimensions = reusable?.dimensions;
    const newDimensions = fresh[0]?.[1].length;
    if (newDimensions !== undefined && newDimensions !== dimensions) {
      // The vector size changed between releases: new vectors replace the old ones.
      dimensions = newDimensions;
      reused.length = 0;
    }
    const made: [string, string][] = [];
    for (const [id, values] of fresh) {
      const encoded = values.length === dimensions ? encodeVector(values) : null;
      if (encoded) made.push([id, encoded]);
    }
    if (dimensions === undefined || reused.length + made.length === 0) return null;
    return { model, dimensions, byId: Object.fromEntries([...reused, ...made]) };
  }

  /** Opens a sealed copy once per five minutes (OpenedCache) and builds what its uses need. */
  private async openCached<T extends Opened>(
    kind: ContentKind,
    providerId: string,
    versionId: string,
    sealed: SealedCopy,
    build: (value: unknown) => T,
  ): Promise<T> {
    const cacheKey = this.cacheKey(kind, providerId, versionId, sealedHash(sealed));
    const cached = this.cache.get(cacheKey);
    if (cached) {
      if (cached.kind !== kind) throw new BoxError("cannot_open");
      return cached as T;
    }
    const value = await openSealed(this.adapters.keys, sealed, { providerId, kind, versionId });
    const opened = build(value);
    // A rough memory estimate: the text, its indexes and (for libraries) the vectors.
    this.cache.set(cacheKey, opened, sealed.ciphertext.length * 6);
    return opened;
  }

  private cacheKey(kind: ContentKind, providerId: string, versionId: string, digest: string) {
    return `${kind}\0${providerId}\0${versionId}\0${digest}`;
  }

  /** Content already open for this kind, provider, version and digest; never opens anything. */
  private peek<K extends Opened["kind"]>(
    kind: K,
    providerId: string,
    versionId: string,
    digest: string,
  ): Extract<Opened, { kind: K }> | undefined {
    const cached = this.cache.get(this.cacheKey(kind, providerId, versionId, digest));
    return cached?.kind === kind ? (cached as Extract<Opened, { kind: K }>) : undefined;
  }

  private openGuidance(providerId: string, versionId: string, sealed: SealedCopy) {
    return this.openCached("guidance", providerId, versionId, sealed, (value): OpenedGuidance => {
      let content: Content;
      try {
        content = parseContent("guidance", value);
      } catch {
        throw new BoxError("cannot_open");
      }
      if (content.kind !== "guidance") throw new BoxError("cannot_open");
      const entries = content.value.entries;
      return { kind: "guidance", entries, index: screenIndex(entries) };
    });
  }

  private openLibrary(providerId: string, versionId: string, sealed: SealedCopy) {
    return this.openCached("library", providerId, versionId, sealed, (value): OpenedLibrary => {
      const { library, vectors } = parseSealedLibrary(value);
      return { kind: "library", library, vectors, search: librarySearch(library.entries, vectors) };
    });
  }

  private openSkill(providerId: string, versionId: string, sealed: SealedCopy) {
    return this.openCached("skill", providerId, versionId, sealed, (value): OpenedSkill => {
      let content: Content;
      try {
        content = parseContent("skill", value);
      } catch {
        throw new BoxError("cannot_open");
      }
      if (content.kind !== "skill") throw new BoxError("cannot_open");
      return { kind: "skill", skill: content.value, index: screenIndexOf([content.value.body]) };
    });
  }

  /**
   * POST /v1/ask: answer a question from a provider's guidance (0.1) or library, in the model's
   * own words. `kind` defaults to "guidance"; a library ask needs `itemId`.
   */
  async ask(token: string | undefined, body: unknown): Promise<AskResult> {
    if (!isObject(body)) throw new BoxError("bad_request");
    const providerId = str(body.providerId, PROVIDER_ID);
    const itemId = optionalItemId(body.itemId);
    const claims = await this.authorize(token, "ask", providerId, itemId);
    const kind = body.kind ?? "guidance";
    if (kind !== "guidance" && kind !== "library") throw new BoxError("bad_request");
    if (kind === "library" && itemId === undefined) throw new BoxError("bad_request");
    const versionId = str(body.versionId, VERSION_ID);
    const providerName = str(body.providerName, PROVIDER_NAME);
    const question = boundedText(body.question, 1000);
    const facts = parseFacts(body.facts);
    const source = parseSource(
      body,
      providerId,
      versionId,
      kind === "library" ? MAX_SEALED_LIBRARY_CHARS : MAX_SEALED_CHARS,
    );
    const ids = {
      providerId,
      versionId,
      ...(claims.spaceId ? { spaceId: claims.spaceId } : {}),
      ...(kind === "library" ? { kind } : {}),
      ...(itemId ? { itemId } : {}),
    };

    // A reference is resolved before anything is counted, so a miss and its retry with the
    // full copy count once, exactly as a call that sent the copy in the first place.
    const ready = source.sealed ? undefined : this.peek(kind, providerId, versionId, source.digest);
    if (!source.sealed && !ready) {
      log("ask", { ...ids, code: "need_sealed" });
      return { needSealed: true };
    }

    if (!this.counters.takeAsk(providerId, claims.spaceId)) {
      log("ask", { ...ids, code: "ceiling" });
      return { refused: "ceiling" };
    }

    let chosen: (GuidanceEntry & { title?: string })[];
    let index: ScreenIndex;
    if (kind === "guidance") {
      const opened =
        ready?.kind === "guidance"
          ? ready
          : await this.openGuidance(providerId, versionId, sealedOf(source));
      this.counters.recordUse(providerId, itemId);
      chosen = selectEntries(opened.entries, question, facts);
      index = opened.index;
    } else {
      const opened =
        ready?.kind === "library"
          ? ready
          : await this.openLibrary(providerId, versionId, sealedOf(source));
      this.counters.recordUse(providerId, itemId);
      chosen = hybridSearch(
        opened.search,
        question,
        facts,
        await this.queryVector(opened, question),
      );
      // The model sees only the chosen entries, so the screen compares with exactly those (an
      // index of a whole 20 MB library per version would cost far more memory than it guards).
      index = screenIndex(chosen);
    }
    if (chosen.length === 0) {
      log("ask", { ...ids, code: "no_match", entries: 0 });
      return { refused: "no_match" };
    }
    const system = systemPrompt(providerName);
    const user = userPrompt(chosen, question, facts);
    let draft = await this.generate(system, user);
    if (draft === null) {
      log("ask", { ...ids, code: "model_declined", entries: chosen.length });
      return { refused: "model_declined" };
    }
    let screen = screenAnswer(draft, index);
    if (!screen.pass) {
      log("ask_rewrite", { ...ids, code: screen.code });
      draft = await this.generate(system, `${user}\n\n${rewritePrompt(draft)}`);
      screen = draft === null ? { pass: false, code: "overlap" } : screenAnswer(draft, index);
    }
    if (!screen.pass || draft === null) {
      log("ask", { ...ids, code: "screened", entries: chosen.length });
      return { refused: "screened" };
    }
    log("ask", { ...ids, code: "answered", entries: chosen.length });
    return { answer: draft, usedEntryIds: chosen.map((entry) => entry.id), screened: true };
  }

  /** The question's embedding, when the library has a full index from the same model. */
  private async queryVector(opened: OpenedLibrary, question: string): Promise<number[] | null> {
    if (opened.search.vectors?.model !== this.adapters.model.embeddingModel) return null;
    const result = await this.adapters.model.embed([question], "query");
    return result.model === opened.search.vectors.model ? (result.vectors[0] ?? null) : null;
  }

  private async generate(system: string, user: string): Promise<string | null> {
    const result = await this.adapters.model.generate(system, user);
    if (result.ok) return result.text;
    if (result.code === "unavailable") throw new BoxError("model_unavailable");
    return null;
  }

  /**
   * POST /v1/skill/run: one step of a skill run. The box opens the sealed skill, gives its body
   * to the model as instructions, and either hands back the tool calls the model asks for (the
   * bot runs them and calls again with `state` and `toolResults`) or returns the final output.
   * The skill's text never leaves the box: every tool call's input and the output are screened
   * against it, a call may only name a tool the bot offered, and the run's `state` is sealed
   * under the provider's own key (src/crypto/run-state.ts), so only an attested box can resume it,
   * after a restart too, until the run's expiry (SKILL_RUN_STATE_TTL_HOURS from its first step).
   */
  async skillRun(token: string | undefined, body: unknown): Promise<SkillRunResult> {
    if (!isObject(body)) throw new BoxError("bad_request");
    const providerId = str(body.providerId, PROVIDER_ID);
    const itemId = str(body.itemId, ITEM_ID);
    const claims = await this.authorize(token, "skill_run", providerId, itemId);
    const versionId = str(body.versionId, VERSION_ID);
    const providerName = str(body.providerName, PROVIDER_NAME);
    const source = parseSource(body, providerId, versionId, MAX_SEALED_CHARS);
    const task = boundedText(body.task, 8_000);
    const context = body.context === undefined ? undefined : boundedText(body.context, 20_000);
    const tools = parseTools(body.tools);
    const hash = source.digest;
    const spaceId = claims.spaceId ?? null;
    const runId = claims.runId ?? null;
    const keyName = providerKeyName(providerId);
    const stateContext = { providerId, itemId, versionId };
    const ids = {
      providerId,
      versionId,
      itemId,
      ...(claims.spaceId ? { spaceId: claims.spaceId } : {}),
    };

    // As for asks: a reference is resolved before the run is counted. The opened skill is held
    // for this step only.
    const ready = source.sealed ? undefined : this.peek("skill", providerId, versionId, hash);
    if (!source.sealed && !ready) {
      log("skill_run", { ...ids, code: "need_sealed" });
      return { needSealed: true };
    }

    let run: RunState;
    // The run's key: made when the first step first needs to hand back a state, unwrapped from
    // the state at later steps.
    let runKey: RunKey | undefined;
    const first = body.state === undefined;
    if (first) {
      if (body.toolResults !== undefined) throw new BoxError("bad_request");
      // A run counts once, here; resumed steps never count as runs.
      if (!this.counters.takeSkillRun(providerId, claims.spaceId)) {
        log("skill_run", { ...ids, code: "ceiling", step: 0 });
        return { refused: "ceiling" };
      }
      run = {
        v: 2,
        providerId,
        itemId,
        versionId,
        sealedHash: hash,
        spaceId,
        runId,
        step: 0,
        expires: this.now() + this.stateTtlMs,
        turns: [{ role: "user", text: skillTaskPrompt(task, context) }],
        pending: [],
      };
    } else {
      // Not a state, changed, or made for another provider, item or version: it does not open.
      const opened = await this.runStates.open(keyName, stateContext, body.state);
      if (!opened || !isRunState(opened.value)) {
        log("skill_run", { ...ids, code: "expired", reasons: "unreadable" });
        return { refused: "expired" };
      }
      const state = opened.value;
      // A state continues only the run it was made for: the same skill, sealed copy, space and
      // run as its first step. Anything else answers as an expired state does.
      if (
        state.providerId !== providerId ||
        state.itemId !== itemId ||
        state.versionId !== versionId ||
        state.sealedHash !== hash ||
        state.spaceId !== spaceId ||
        state.runId !== runId
      ) {
        log("skill_run", { ...ids, code: "expired", reasons: "binding", step: state.step });
        return { refused: "expired" };
      }
      if (state.expires <= this.now()) {
        log("skill_run", { ...ids, code: "expired", reasons: "ttl", step: state.step });
        return { refused: "expired" };
      }
      if (state.step >= MAX_SKILL_STEPS) {
        log("skill_run", { ...ids, code: "too_many_steps", step: state.step });
        return { refused: "too_many_steps" };
      }
      run = state;
      runKey = opened.runKey;
      run.turns.push(parseToolResults(body.toolResults, run.pending));
      run.pending = [];
      // Counted after the request is known to be well formed, before the model is called.
      if (!this.counters.takeRunStep(runKey.runId, run.expires, MAX_RESUMED_STEPS_PER_RUN)) {
        log("skill_run", { ...ids, code: "too_many_steps", step: run.step, mode: "replay" });
        return { refused: "too_many_steps" };
      }
    }

    const skill = ready ?? (await this.openSkill(providerId, versionId, sealedOf(source)));
    if (first) this.counters.recordUse(providerId, itemId);
    const system = skillSystemPrompt(providerName, skill.skill);
    const result = await this.adapters.model.generateWithTools(system, run.turns, tools);
    run.step += 1;
    const step = { ...ids, step: run.step };
    if (!result.ok) {
      if (result.code === "unavailable") throw new BoxError("model_unavailable");
      log("skill_run", { ...step, code: "model_declined" });
      return { refused: "model_declined" };
    }

    if (result.kind === "text")
      return this.finishSkillRun(system, run, result.text, result.parts, skill.index, step);

    if (run.step >= MAX_SKILL_STEPS) {
      log("skill_run", { ...step, code: "too_many_steps" });
      return { refused: "too_many_steps" };
    }
    const offered = new Set(tools.map((tool) => tool.name));
    if (
      result.calls.length > MAX_CALLS_PER_STEP ||
      result.calls.some((call) => !offered.has(call.name))
    ) {
      // A call to a tool the bot did not offer is never handed out.
      log("skill_run", { ...step, code: "model_declined", count: result.calls.length });
      return { refused: "model_declined" };
    }
    if (result.calls.some((call) => !screenToolInput(call.input, skill.index).pass)) {
      log("skill_run", { ...step, code: "screened", count: result.calls.length });
      return { refused: "screened" };
    }
    const calls = result.calls.map((call, index) => ({
      id: `c${run.step}_${index}`,
      name: call.name,
      input: call.input,
      ...(call.modelCallId ? { modelCallId: call.modelCallId } : {}),
    }));
    run.turns.push({
      role: "model",
      parts: result.parts,
      calls: calls.map(({ name, modelCallId }) => ({
        name,
        ...(modelCallId ? { modelCallId } : {}),
      })),
    });
    run.pending = calls.map(({ id, name, modelCallId }) => ({
      id,
      name,
      ...(modelCallId ? { modelCallId } : {}),
    }));
    // The expiry stays the one set at the first step; every step seals with a fresh IV.
    runKey ??= await this.runStates.start(keyName, stateContext);
    const state = await this.runStates.seal(runKey, run);
    if (state.length > MAX_STATE_CHARS) {
      // The run has carried too much (tool results) to continue.
      log("skill_run", { ...step, code: "too_many_steps", bytes: state.length });
      return { refused: "too_many_steps" };
    }
    log("skill_run", { ...step, code: "tool_calls", count: calls.length });
    return {
      status: "tool_calls",
      calls: calls.map(({ id, name, input }) => ({ id, name, input })),
      state,
    };
  }

  /** Screens a run's final output against the skill body, with one rewrite, as answers are. */
  private async finishSkillRun(
    system: string,
    run: RunState,
    text: string,
    parts: unknown,
    index: ScreenIndex,
    ids: { providerId: string; versionId: string; itemId: string; step: number },
  ): Promise<SkillRunResult> {
    let output: string | null = text;
    let screen = screenAnswer(output, index);
    if (!screen.pass) {
      log("skill_rewrite", { ...ids, code: screen.code });
      const rewrite = await this.adapters.model.generateWithTools(
        system,
        [
          ...run.turns,
          { role: "model", parts, calls: [] },
          { role: "user", text: skillRewritePrompt(output) },
        ],
        [],
      );
      if (!rewrite.ok && rewrite.code === "unavailable") throw new BoxError("model_unavailable");
      output = rewrite.ok && rewrite.kind === "text" ? rewrite.text : null;
      screen = output === null ? { pass: false, code: "overlap" } : screenAnswer(output, index);
    }
    if (!screen.pass || output === null) {
      log("skill_run", { ...ids, code: "screened" });
      return { refused: "screened" };
    }
    log("skill_run", { ...ids, code: "done" });
    return { status: "done", output, screened: true };
  }

  /** POST /v1/receipt: a signed account of a provider's uses and of changes to their key's rules. */
  async receipt(token: string | undefined, body: unknown) {
    if (!isObject(body)) throw new BoxError("bad_request");
    const providerId = str(body.providerId, PROVIDER_ID);
    await this.authorize(token, "receipt", providerId, optionalItemId(body.itemId));
    const keyName = providerKeyName(providerId);
    if (body.keyName !== keyName) throw new BoxError("wrong_key");
    const since = typeof body.since === "string" ? new Date(body.since) : new Date(Number.NaN);
    const to = new Date(this.now());
    if (
      Number.isNaN(since.getTime()) ||
      since > to ||
      to.getTime() - since.getTime() > MAX_RECEIPT_DAYS * 86_400_000
    )
      throw new BoxError("bad_request");

    const rules = await this.adapters.auditLog
      .keyRuleChanges(keyName, since)
      .catch(() => ({ ok: false }) as const);
    const keyRuleChanges: KeyRuleChange[] | "couldNotCheck" = rules.ok
      ? rules.changes
      : "couldNotCheck";
    const identity = await this.identity();
    const payload = {
      providerId,
      keyName,
      period: { from: since.toISOString(), to: to.toISOString() },
      usesByDay: this.counters.usesByDay(providerId, since, to),
      // Per library or skill (the itemId Allspice's API names in asks and skill runs).
      usesByItem: this.counters.usesByItem(providerId, since, to),
      // Use counts live in memory and restart from zero when the box restarts.
      usesCountedSince: this.counters.countingSince.toISOString(),
      boxVersion: this.boxVersion,
      imageDigest: identity.imageDigest,
      keyRuleChanges,
      issuedAt: to.toISOString(),
    };
    log("receipt", { providerId, count: rules.ok ? rules.changes.length : -1 });
    return {
      payload,
      signature: await signReceiptPayload(this.keys, payload),
      // 0.4.0: a post-quantum signature over the same bytes; `signature` stays for older checkers.
      mldsaSignature: await signReceiptPayloadMlDsa(this.keys, payload),
    };
  }
}
