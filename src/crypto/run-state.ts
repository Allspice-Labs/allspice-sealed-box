/**
 * The `state` of a skill run: what the box needs to carry on a run at its next step (the
 * conversation so far, the calls it is waiting on), handed to Allspice's bot between steps so the
 * box keeps nothing between requests. A person may approve a tool call hours or days later, and
 * the box may have restarted (or been replaced by a later release) in between, so a state is
 * sealed under the provider's own Cloud KMS key, as sealed copies are (src/crypto/sealed.ts):
 *
 *   run DEK    = 32 random bytes, made at the run's first step, one per run
 *   aad        = "allspice-skill-state/v2" \0 providerId \0 itemId \0 versionId
 *   wrappedDek = KeyService.wrap(provider's key, run DEK, aad)   (Cloud KMS encrypt, same aad)
 *   sealed     = iv (12 random bytes, fresh every step) || AES-256-GCM(run DEK, iv, aad, UTF-8 JSON)
 *   state      = "v2." base64url(wrappedDek) "." base64url(sealed)
 *
 * Only an attested box image can unwrap the run DEK (the key's IAM rule), so Allspice carries a
 * state but cannot open it. Every step of a run re-encrypts with the same run DEK and a new IV;
 * later steps unwrap it once (one KMS call) and keep it in memory for up to 15 minutes, keyed by a
 * hash of the wrapped DEK, so a fast run does not call KMS at every step. The purpose string in
 * the aad keeps a state's wrapped DEK from opening as a sealed copy's, and the other way round.
 * The skill's own text is never in a state; each step opens the sealed skill again.
 */
import { createHash } from "node:crypto";
import { fromBase64Url, toBase64Url } from "../client/encrypt-for-box.ts";
import { BoxError } from "../errors.ts";
import type { KeyService } from "../ports.ts";

export const STATE_PURPOSE = "allspice-skill-state/v2";
/** A state larger than this is not accepted (the run has grown too large to carry on). */
export const MAX_STATE_CHARS = 4_000_000;
const STATE = /^v2\.([A-Za-z0-9_-]{1,4096})\.([A-Za-z0-9_-]+)$/;
const DEK_CACHE_MS = 15 * 60 * 1000;
const MAX_CACHED_DEKS = 10_000;

/** What a state is bound to at the key level: the KMS key's provider and the run's item. */
export type StateContext = { providerId: string; itemId: string; versionId: string };

export function stateAad({ providerId, itemId, versionId }: StateContext): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(`${STATE_PURPOSE}\0${providerId}\0${itemId}\0${versionId}`);
}

/** A run's unwrapped data key, held in memory only. `runId` is the hash of its wrapped DEK. */
export type RunKey = {
  readonly runId: string;
  readonly wrapped: string;
  readonly aad: Uint8Array<ArrayBuffer>;
  readonly key: CryptoKey;
};

export class RunStates {
  private readonly keys: KeyService;
  private readonly now: () => number;
  private readonly cache = new Map<string, { key: CryptoKey; until: number }>();

  constructor(keys: KeyService, now: () => number = Date.now) {
    this.keys = keys;
    this.now = now;
  }

  /** A new run's key: a fresh DEK, wrapped with the provider's KMS key. */
  async start(keyName: string, context: StateContext): Promise<RunKey> {
    const dek = crypto.getRandomValues(new Uint8Array(32));
    const aad = stateAad(context);
    try {
      let wrapped: Uint8Array;
      try {
        wrapped = await this.keys.wrap(keyName, dek, aad);
      } catch (error) {
        if (error instanceof BoxError) throw error;
        throw new BoxError("key_unavailable", { cause: error });
      }
      const key = await importDek(dek);
      const runKey = makeRunKey(toBase64Url(wrapped), aad, key);
      this.remember(keyName, runKey);
      return runKey;
    } finally {
      dek.fill(0);
    }
  }

  /**
   * The state's contents and its run key, or null when the state cannot be opened: not a state,
   * changed, or made for another provider, item or version (KMS or AES-GCM refuses the aad).
   * Throws `key_unavailable` when KMS cannot be reached, which is not the state's fault.
   */
  async open(
    keyName: string,
    context: StateContext,
    state: unknown,
  ): Promise<{ value: unknown; runKey: RunKey } | null> {
    if (typeof state !== "string" || state.length > MAX_STATE_CHARS) return null;
    const match = STATE.exec(state);
    if (!match) return null;
    const [, wrapped = "", sealed = ""] = match;
    const aad = stateAad(context);
    const runKey = await this.unwrap(keyName, wrapped, aad);
    if (!runKey) return null;
    try {
      const bytes = fromBase64Url(sealed);
      if (bytes.length < 12 + 16) return null;
      const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: bytes.slice(0, 12), additionalData: aad },
        runKey.key,
        bytes.slice(12),
      );
      return { value: JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plain)), runKey };
    } catch {
      return null;
    }
  }

  /** Encrypts a run's state with its run key and a fresh IV. */
  async seal(runKey: RunKey, value: unknown): Promise<string> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: runKey.aad },
      runKey.key,
      new TextEncoder().encode(JSON.stringify(value)),
    );
    const out = new Uint8Array(12 + ciphertext.byteLength);
    out.set(iv);
    out.set(new Uint8Array(ciphertext), 12);
    return `v2.${runKey.wrapped}.${toBase64Url(out)}`;
  }

  private async unwrap(
    keyName: string,
    wrapped: string,
    aad: Uint8Array<ArrayBuffer>,
  ): Promise<RunKey | null> {
    const id = cacheId(keyName, wrapped, aad);
    const cached = this.cache.get(id);
    if (cached && cached.until > this.now()) return makeRunKey(wrapped, aad, cached.key);
    if (cached) this.cache.delete(id);
    let dek: Uint8Array;
    try {
      dek = await this.keys.unwrap(keyName, fromBase64Url(wrapped), aad);
    } catch (error) {
      // KMS refusing the wrapped key or its aad (cannot_open) means the state is not one this
      // provider's run made; anything else means the key is out of reach for now.
      if (error instanceof BoxError && error.code === "cannot_open") return null;
      if (error instanceof BoxError) throw error;
      throw new BoxError("key_unavailable", { cause: error });
    }
    try {
      if (dek.length !== 32) return null;
      const runKey = makeRunKey(wrapped, aad, await importDek(dek));
      this.remember(keyName, runKey);
      return runKey;
    } finally {
      dek.fill(0);
    }
  }

  private remember(keyName: string, runKey: RunKey): void {
    const now = this.now();
    if (this.cache.size >= MAX_CACHED_DEKS) {
      for (const [id, entry] of this.cache) if (entry.until <= now) this.cache.delete(id);
      // Still full: drop the oldest (a dropped key costs one more KMS call, nothing else).
      for (const id of this.cache.keys()) {
        if (this.cache.size < MAX_CACHED_DEKS) break;
        this.cache.delete(id);
      }
    }
    this.cache.set(cacheId(keyName, runKey.wrapped, runKey.aad), {
      key: runKey.key,
      until: now + DEK_CACHE_MS,
    });
  }
}

function importDek(dek: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", new Uint8Array(dek), "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
}

function makeRunKey(wrapped: string, aad: Uint8Array<ArrayBuffer>, key: CryptoKey): RunKey {
  return { runId: createHash("sha256").update(wrapped).digest("base64url"), wrapped, aad, key };
}

/** The cache holds a key only for the same KMS key, aad and wrapped DEK it was unwrapped with. */
function cacheId(keyName: string, wrapped: string, aad: Uint8Array): string {
  return createHash("sha256")
    .update(keyName)
    .update("\0")
    .update(aad)
    .update("\0")
    .update(wrapped)
    .digest("base64url");
}
