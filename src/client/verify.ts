/**
 * Checks a provider (or anyone) can run without trusting Allspice: that a receipt was signed by a
 * box, and that the box's keys belong to an attested image. No imports; runs in a browser or
 * Node 24. See README, "Verify a receipt".
 */

export type Ed25519PublicJwk = { kty: "OKP"; crv: "Ed25519"; x: string };

/**
 * Canonical JSON: object keys sorted by UTF-16 code unit, no whitespace, `undefined` members
 * dropped. The receipt signature covers exactly these bytes.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    const text = JSON.stringify(value);
    if (text === undefined) throw new Error("value cannot be represented in JSON");
    return text;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const members = Object.entries(value as Record<string, unknown>)
    .filter(([, member]) => member !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, member]) => `${JSON.stringify(key)}:${canonicalJson(member)}`);
  return `{${members.join(",")}}`;
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("not base64url");
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function hex(bytes: ArrayBuffer): string {
  return [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** True when `signature` (base64url) is the box's Ed25519 signature over canonicalJson(payload). */
export async function verifyReceipt(
  payload: unknown,
  signature: string,
  receiptPublicJwk: Ed25519PublicJwk,
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: receiptPublicJwk.x },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      fromBase64Url(signature),
      new TextEncoder().encode(canonicalJson(payload)),
    );
  } catch {
    return false;
  }
}

/**
 * The nonce the box puts in its attestation token for one of its public keys: lowercase hex
 * SHA-256 of the raw public key (Ed25519: the 32-byte key; P-256: the 65-byte uncompressed point).
 */
export async function publicKeyNonce(jwk: Ed25519PublicJwk | { kty: "EC"; x: string; y: string }) {
  const raw =
    jwk.kty === "OKP"
      ? fromBase64Url(jwk.x)
      : new Uint8Array([4, ...fromBase64Url(jwk.x), ...fromBase64Url(jwk.y)]);
  return hex(await crypto.subtle.digest("SHA-256", raw));
}

/**
 * 0.3.0: the nonce for a key given as raw bytes in base64url (the ML-KEM-768 drop key): lowercase
 * hex SHA-256 of those bytes. For the TLS key the box lists the hash itself (`tlsKey.spkiSha256`,
 * base64url), and its nonce is the same hash in hex: see `hashNonce`.
 */
export async function rawKeyNonce(rawBase64Url: string) {
  return hex(await crypto.subtle.digest("SHA-256", fromBase64Url(rawBase64Url)));
}

/** A base64url SHA-256 (such as `tlsKey.spkiSha256`) as the lowercase hex nonce the box sends. */
export function hashNonce(sha256Base64Url: string) {
  return hex(fromBase64Url(sha256Base64Url).buffer);
}

export type IdentityCheck = { ok: true; imageDigest: string } | { ok: false; reason: string };

type Jwks = { keys: (JsonWebKey & { kid?: string })[] };

/**
 * Checks the `attestation` token from `/v1/identity`:
 *  - it is an RS256 JWT signed by Google's Confidential Space attestation service (`jwks`: the
 *    keys at the `jwks_uri` of https://confidentialcomputing.googleapis.com/.well-known/openid-configuration),
 *  - it has not expired, and comes from a production Confidential Space image
 *    (`swname` CONFIDENTIAL_SPACE, `dbgstat` disabled-since-boot),
 *  - its nonces include the hash of the receipt key (so receipts signed by that key came from
 *    this image) and of the drop key, and from 0.3.0 of the ML-KEM drop key and the TLS key,
 *  - the image digest equals the published release digest you expect.
 */
export async function verifyIdentity(
  identity: {
    attestation: string | null;
    dropKey: {
      jwk: { kty: "EC"; x: string; y: string };
      hybrid?: { kem: { publicKey: string } } | null;
    };
    receiptKey: { jwk: Ed25519PublicJwk };
    tlsKey?: { spkiSha256: string } | null;
  },
  expectedImageDigest: string,
  jwks: Jwks,
  now: Date = new Date(),
): Promise<IdentityCheck> {
  if (!identity.attestation) return { ok: false, reason: "no attestation (not a sealed box)" };
  const parts = identity.attestation.split(".");
  if (parts.length !== 3) return { ok: false, reason: "not a JWT" };
  const [headerPart, claimsPart, signaturePart] = parts as [string, string, string];
  const decode = (part: string) => JSON.parse(new TextDecoder().decode(fromBase64Url(part)));
  const header = decode(headerPart) as { alg?: string; kid?: string };
  if (header.alg !== "RS256") return { ok: false, reason: "unexpected signing algorithm" };
  const jwk = jwks.keys.find((key) => key.kid === header.kid);
  if (!jwk?.n || !jwk.e) return { ok: false, reason: "signing key not in Google's key set" };
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "RSA", n: jwk.n, e: jwk.e },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const signed = new TextEncoder().encode(`${headerPart}.${claimsPart}`);
  if (!(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, fromBase64Url(signaturePart), signed)))
    return { ok: false, reason: "bad signature" };
  const claims = decode(claimsPart) as {
    iss?: string;
    exp?: number;
    swname?: string;
    dbgstat?: string;
    eat_nonce?: string | string[];
    submods?: { container?: { image_digest?: string } };
  };
  if (claims.iss !== "https://confidentialcomputing.googleapis.com")
    return { ok: false, reason: "wrong issuer" };
  if (!claims.exp || claims.exp * 1000 < now.getTime()) return { ok: false, reason: "expired" };
  if (claims.swname !== "CONFIDENTIAL_SPACE")
    return { ok: false, reason: "not Confidential Space" };
  if (claims.dbgstat !== "disabled-since-boot") return { ok: false, reason: "debug image" };
  const nonces = ([] as string[]).concat(claims.eat_nonce ?? []);
  if (!nonces.includes(await publicKeyNonce(identity.receiptKey.jwk)))
    return { ok: false, reason: "receipt key not bound to the attestation" };
  if (!nonces.includes(await publicKeyNonce(identity.dropKey.jwk)))
    return { ok: false, reason: "drop key not bound to the attestation" };
  // 0.3.0: every key a box lists must be bound too.
  const hybrid = identity.dropKey.hybrid;
  if (hybrid && !nonces.includes(await rawKeyNonce(hybrid.kem.publicKey)))
    return { ok: false, reason: "ML-KEM drop key not bound to the attestation" };
  if (identity.tlsKey && !nonces.includes(hashNonce(identity.tlsKey.spkiSha256)))
    return { ok: false, reason: "TLS key not bound to the attestation" };
  const digest = claims.submods?.container?.image_digest;
  if (digest !== expectedImageDigest) return { ok: false, reason: "different image digest" };
  return { ok: true, imageDigest: digest };
}
