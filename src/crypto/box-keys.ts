/**
 * The box's own two key pairs, made fresh in memory every time the box starts and never stored:
 *  - the drop key (ECDH P-256): providers encrypt uploads to it (src/client/encrypt-for-box.ts);
 *  - the receipt key (Ed25519): the box signs receipts with it.
 * The private halves cannot be exported (`extractable: false`), so no code path can send them
 * anywhere. Both public keys are bound to the attested image through the attestation nonces
 * (src/box/box.ts, identity), so a key a box presents can be traced to the image that made it.
 */

import {
  DROP_ALG,
  type DropEnvelope,
  deriveDropAesKey,
  dropAad,
  dropKeyId,
  type EcPublicJwk,
  type EnvelopeKind,
  fromBase64Url,
  toBase64Url,
} from "../client/encrypt-for-box.ts";
import { canonicalJson, publicKeyNonce } from "../client/verify.ts";
import { BoxError } from "../errors.ts";

export type BoxKeys = {
  drop: { privateKey: CryptoKey; jwk: EcPublicJwk; kid: string };
  receipt: { privateKey: CryptoKey; jwk: { kty: "OKP"; crv: "Ed25519"; x: string } };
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
  return {
    drop: { privateKey: drop.privateKey, jwk: dropJwk, kid: await dropKeyId(dropJwk) },
    receipt: { privateKey: receipt.privateKey, jwk: receiptJwk },
    nonces: [await publicKeyNonce(dropJwk), await publicKeyNonce(receiptJwk)],
  };
}

const BASE64URL = /^[A-Za-z0-9_-]+$/;
/** Ciphertext size caps, in base64url characters: guidance and skills are small, libraries not. */
const MAX_ENVELOPE_CHARS = 2_000_000;
export const MAX_LIBRARY_ENVELOPE_CHARS = 64_000_000;

/** Opens an upload envelope with the drop key; returns the parsed JSON content. */
export async function openEnvelope(
  keys: BoxKeys,
  envelope: unknown,
  providerId: string,
  kind: EnvelopeKind,
): Promise<unknown> {
  const e = envelope as Partial<DropEnvelope> | null;
  const max =
    kind === "library" || kind === "library-delta"
      ? MAX_LIBRARY_ENVELOPE_CHARS
      : MAX_ENVELOPE_CHARS;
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
  try {
    return JSON.parse(text);
  } catch {
    // JSON.parse's message quotes the input, so the cause is deliberately not kept.
    throw new BoxError("bad_shape");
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
