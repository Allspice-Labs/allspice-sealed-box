/**
 * The box's own key pairs, made fresh in memory every time the box starts and never stored:
 *  - the drop key (ECDH P-256): providers encrypt uploads to it (src/client/encrypt-for-box.ts);
 *  - the hybrid drop key's ML-KEM-768 half (0.3.0): version 2 uploads are encrypted to both, so
 *    they stay closed to a future quantum computer;
 *  - the receipt key (Ed25519): the box signs receipts with it;
 *  - the receipt key's ML-DSA-65 half (0.4.0): every receipt also carries a post-quantum
 *    signature over the same bytes;
 *  - the TLS key (0.3.0, src/crypto/tls-cert.ts; ML-DSA-65 from 0.4.0): Allspice's API reaches the
 *    box over TLS with a post-quantum key exchange and pins this key.
 * The WebCrypto private halves cannot be exported (`extractable: false`), so no code path can send
 * them anywhere; the TLS key is a Node KeyObject that TLS reads from memory. Every public key is
 * bound to the attested image through the attestation nonces (src/box/box.ts, identity), so a key
 * a box presents can be traced to the image that made it.
 */

import {
  DROP_ALG,
  DROP_ALG_V2,
  type DropEnvelope,
  type DropEnvelopeV2,
  deriveDropAesKey,
  deriveHybridAesKey,
  dropAad,
  dropKeyId,
  type EcPublicJwk,
  type EnvelopeKind,
  fromBase64Url,
  type HybridDropKey,
  hybridInfo,
  hybridKeyId,
  KEM_ALG,
  kemSubtle,
  toBase64Url,
} from "../client/encrypt-for-box.ts";
import {
  canonicalJson,
  MLDSA_ALG,
  type MlDsaPublicKey,
  publicKeyNonce,
  rawKeyNonce,
} from "../client/verify.ts";
import { BoxError } from "../errors.ts";
import { makeTlsIdentity, type TlsIdentity } from "./tls-cert.ts";

export type BoxKeys = {
  drop: { privateKey: CryptoKey; jwk: EcPublicJwk; kid: string };
  /** 0.3.0: the ML-KEM-768 half of the hybrid drop key. */
  kem: { privateKey: CryptoKey; hybrid: HybridDropKey };
  receipt: {
    privateKey: CryptoKey;
    jwk: { kty: "OKP"; crv: "Ed25519"; x: string };
    /** 0.4.0: the ML-DSA-65 half; receipts carry both signatures. */
    mldsa: { privateKey: CryptoKey; publicKey: MlDsaPublicKey };
  };
  /** 0.3.0: the TLS key and certificate. */
  tls: TlsIdentity;
  nonces: string[];
};

export async function generateBoxKeys(): Promise<BoxKeys> {
  const drop = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const receipt = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const dropPublic = (await crypto.subtle.exportKey("jwk", drop.publicKey)) as JsonWebKey;
  const receiptPublic = (await crypto.subtle.exportKey("jwk", receipt.publicKey)) as JsonWebKey;
  const dropJwk: EcPublicJwk = {
    kty: "EC",
    crv: "P-256",
    x: dropPublic.x ?? "",
    y: dropPublic.y ?? "",
  };
  const receiptJwk = { kty: "OKP", crv: "Ed25519", x: receiptPublic.x ?? "" } as const;
  // TypeScript's DOM types don't name ML-KEM's usages yet.
  const kemUsages = ["encapsulateBits", "decapsulateBits"] as unknown as KeyUsage[];
  const kem = (await crypto.subtle.generateKey(
    { name: KEM_ALG },
    false,
    kemUsages,
  )) as CryptoKeyPair;
  const kemPublic = toBase64Url(
    new Uint8Array(
      await (
        crypto.subtle as unknown as {
          exportKey(format: "raw-public", key: CryptoKey): Promise<ArrayBuffer>;
        }
      ).exportKey("raw-public", kem.publicKey),
    ),
  );
  const mldsa = (await crypto.subtle.generateKey({ name: MLDSA_ALG }, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const mldsaPublic = toBase64Url(
    new Uint8Array(
      await (
        crypto.subtle as unknown as {
          exportKey(format: "raw-public", key: CryptoKey): Promise<ArrayBuffer>;
        }
      ).exportKey("raw-public", mldsa.publicKey),
    ),
  );
  const tls = makeTlsIdentity();
  return {
    drop: { privateKey: drop.privateKey, jwk: dropJwk, kid: await dropKeyId(dropJwk) },
    kem: {
      privateKey: kem.privateKey,
      hybrid: {
        alg: DROP_ALG_V2,
        kid: await hybridKeyId(dropJwk, kemPublic),
        kem: { alg: KEM_ALG, publicKey: kemPublic },
      },
    },
    receipt: {
      privateKey: receipt.privateKey,
      jwk: receiptJwk,
      mldsa: {
        privateKey: mldsa.privateKey,
        publicKey: { alg: MLDSA_ALG, publicKey: mldsaPublic },
      },
    },
    tls,
    // Five of the token's six nonces: drop P-256, receipt, drop ML-KEM, TLS, receipt ML-DSA.
    nonces: [
      await publicKeyNonce(dropJwk),
      await publicKeyNonce(receiptJwk),
      await rawKeyNonce(kemPublic),
      tls.nonce,
      await rawKeyNonce(mldsaPublic),
    ],
  };
}

const BASE64URL = /^[A-Za-z0-9_-]+$/;
/** Ciphertext size caps, in base64url characters: guidance and skills are small, libraries not. */
const MAX_ENVELOPE_CHARS = 2_000_000;
export const MAX_LIBRARY_ENVELOPE_CHARS = 64_000_000;

/** base64url of 1088 bytes, without padding. */
const KEM_CIPHERTEXT_CHARS = 1451;

/**
 * Opens an upload envelope with the drop key (version 1) or the hybrid drop key (version 2, from
 * 0.3.0); returns the parsed JSON content.
 */
export async function openEnvelope(
  keys: BoxKeys,
  envelope: unknown,
  providerId: string,
  kind: EnvelopeKind,
): Promise<unknown> {
  const max =
    kind === "library" || kind === "library-delta"
      ? MAX_LIBRARY_ENVELOPE_CHARS
      : MAX_ENVELOPE_CHARS;
  if ((envelope as { v?: unknown } | null)?.v === 2)
    return parse(
      await openHybrid(keys, envelope as Partial<DropEnvelopeV2>, providerId, kind, max),
    );
  const e = envelope as Partial<DropEnvelope> | null;
  if (
    e?.v !== 1 ||
    e.alg !== DROP_ALG ||
    typeof e.kid !== "string" ||
    typeof e.iv !== "string" ||
    typeof e.ciphertext !== "string" ||
    e.ciphertext.length > max ||
    !BASE64URL.test(e.ciphertext) ||
    e.epk?.kty !== "EC" ||
    e.epk.crv !== "P-256" ||
    typeof e.epk.x !== "string" ||
    typeof e.epk.y !== "string"
  )
    throw new BoxError("bad_request");
  if (e.kid !== keys.drop.kid) throw new BoxError("drop_key_changed");
  let text: string;
  try {
    const ephemeral = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: e.epk.x, y: e.epk.y },
      { name: "ECDH", namedCurve: "P-256" },
      false,
      [],
    );
    const aesKey = await deriveDropAesKey(keys.drop.privateKey, ephemeral, "decrypt");
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64Url(e.iv), additionalData: dropAad(providerId, kind) },
      aesKey,
      fromBase64Url(e.ciphertext),
    );
    text = new TextDecoder("utf-8", { fatal: true }).decode(plain);
  } catch (error) {
    throw new BoxError("cannot_open", { cause: error });
  }
  return parse(text);
}

function parse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    // JSON.parse's message quotes the input, so the cause is deliberately not kept.
    throw new BoxError("bad_shape");
  }
}

async function openHybrid(
  keys: BoxKeys,
  e: Partial<DropEnvelopeV2>,
  providerId: string,
  kind: EnvelopeKind,
  max: number,
): Promise<string> {
  if (
    e.alg !== DROP_ALG_V2 ||
    typeof e.kid !== "string" ||
    typeof e.iv !== "string" ||
    typeof e.ciphertext !== "string" ||
    e.ciphertext.length > max ||
    !BASE64URL.test(e.ciphertext) ||
    typeof e.kem !== "string" ||
    e.kem.length !== KEM_CIPHERTEXT_CHARS ||
    !BASE64URL.test(e.kem) ||
    e.epk?.kty !== "EC" ||
    e.epk.crv !== "P-256" ||
    typeof e.epk.x !== "string" ||
    typeof e.epk.y !== "string"
  )
    throw new BoxError("bad_request");
  if (e.kid !== keys.kem.hybrid.kid) throw new BoxError("drop_key_changed");
  try {
    const ephemeral = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: e.epk.x, y: e.epk.y },
      { name: "ECDH", namedCurve: "P-256" },
      false,
      [],
    );
    const ecdh = await crypto.subtle.deriveBits(
      { name: "ECDH", public: ephemeral },
      keys.drop.privateKey,
      256,
    );
    const kemCiphertext = fromBase64Url(e.kem);
    const kemShared = await kemSubtle().decapsulateBits(
      { name: KEM_ALG },
      keys.kem.privateKey,
      kemCiphertext,
    );
    const aesKey = await deriveHybridAesKey(
      ecdh,
      kemShared,
      await hybridInfo(e.kid, e.epk, kemCiphertext),
      "decrypt",
    );
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64Url(e.iv), additionalData: dropAad(providerId, kind) },
      aesKey,
      fromBase64Url(e.ciphertext),
    );
    return new TextDecoder("utf-8", { fatal: true }).decode(plain);
  } catch (error) {
    throw new BoxError("cannot_open", { cause: error });
  }
}

/** Ed25519 signature (base64url) over canonicalJson(payload). */
export async function signReceiptPayload(keys: BoxKeys, payload: unknown): Promise<string> {
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" },
    keys.receipt.privateKey,
    new TextEncoder().encode(canonicalJson(payload)),
  );
  return toBase64Url(new Uint8Array(signature));
}

/** 0.4.0: ML-DSA-65 signature (base64url) over the same canonicalJson(payload). */
export async function signReceiptPayloadMlDsa(keys: BoxKeys, payload: unknown): Promise<string> {
  const signature = await crypto.subtle.sign(
    { name: MLDSA_ALG },
    keys.receipt.mldsa.privateKey,
    new TextEncoder().encode(canonicalJson(payload)),
  );
  return toBase64Url(new Uint8Array(signature));
}
