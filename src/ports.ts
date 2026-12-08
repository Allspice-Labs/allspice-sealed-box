/**
 * The four things the box needs from the outside world. Each has a `gcp` implementation (used by
 * the production image, see src/adapters/gcp) and a `local` one (for development and tests, see
 * src/adapters/local). The production entry point (src/main.ts) can only build the gcp ones.
 */

/** Wraps and unwraps data keys with a provider's key. Content itself never goes here. */
export interface KeyService {
  wrap(keyName: string, dek: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
  unwrap(keyName: string, wrapped: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
}

/** Proves which image is running. `null` when there is no attestation (local mode). */
export interface Attestor {
  token(audience: string, nonces: string[]): Promise<string | null>;
  /** The running image's digest (`sha256:...`), or null when unknown. */
  imageDigest(): Promise<string | null>;
}

export type ModelResult =
  | { ok: true; text: string }
  | { ok: false; code: "blocked" | "empty" | "unavailable" };

/** A tool the bot offered a skill run: the box passes it to the model as a function declaration. */
export type ToolSpec = { name: string; description: string; inputSchema: Record<string, unknown> };

/** A tool call the model asked for. `modelCallId` is the model's own id for it, when it gives one. */
export type ModelToolCall = { name: string; input: Record<string, unknown>; modelCallId?: string };

/**
 * One turn of a skill run's conversation. A model turn keeps `parts`, the adapter's own record of
 * what the model said (for Vertex, the raw content parts with any thought signatures), so the
 * adapter can replay it exactly; the box never reads or returns it.
 */
export type Turn =
  | { role: "user"; text: string }
  | { role: "model"; parts: unknown; calls: { name: string; modelCallId?: string }[] }
  | {
      role: "tool";
      results: { name: string; modelCallId?: string; output: string; isError: boolean }[];
    };

export type ToolModelResult =
  | { ok: true; kind: "text"; text: string; parts: unknown }
  | { ok: true; kind: "calls"; calls: ModelToolCall[]; parts: unknown }
  | { ok: false; code: "blocked" | "empty" | "unavailable" };

/**
 * Embeddings for library search: one vector per input, or null where it could not be made.
 * `model` names the embedding model, stored with the vectors so a query is only ever compared
 * with vectors from the same model.
 */
export type EmbedResult = { model: string; vectors: (number[] | null)[] };

/**
 * The language model. The only place provider content leaves the box (to Vertex AI): inside a
 * prompt, and, for libraries, inside the embedding requests made when a library is sealed.
 */
export interface Model {
  generate(system: string, user: string): Promise<ModelResult>;
  /** Gemini function calling: the model either answers in text or asks for tool calls. */
  generateWithTools(system: string, turns: Turn[], tools: ToolSpec[]): Promise<ToolModelResult>;
  /** Never throws: an input whose vector could not be made is null. */
  embed(texts: string[], task: "document" | "query"): Promise<EmbedResult>;
  /** The embedding model `embed` uses now. */
  readonly embeddingModel: string;
}

export type KeyRuleChange = { time: string; method: string; principal: string; resource: string };

export type KeyRuleChanges = { ok: true; changes: KeyRuleChange[] } | { ok: false };

/** Reads who changed the rules around a provider's key (Admin Activity audit logs). */
export interface AuditLogReader {
  /** Never throws: a failed read is `{ ok: false }`, which receipts show as "couldNotCheck". */
  keyRuleChanges(keyName: string, since: Date): Promise<KeyRuleChanges>;
}

export type Adapters = {
  keys: KeyService;
  attestor: Attestor;
  model: Model;
  auditLog: AuditLogReader;
};
