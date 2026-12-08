/**
 * Encrypt a provider's content for the sealed box, before it leaves the provider's computer.
 *
 * This file has no imports and runs unchanged in a browser or in Node 24 (both have WebCrypto,
 * `btoa` and `atob`). Allspice's upload page uses it, and `bin/seal-upload.ts` wraps it for
 * providers who would rather not trust a web page served by Allspice.
 *
 * The envelope is addressed to the box's "drop key", an ECDH P-256 key pair the box generates in
 * memory when it starts. Only that running box holds the private half, so only it can open the
 * envelope; Allspice's servers carry the envelope but cannot read it. Check the drop key against
 * the box's attestation (see README, "Verify the box") before you trust it.
 *
 * Format, version 1 (every binary field is base64url without padding):
 *   1. Make a fresh ephemeral ECDH P-256 key pair.
 *   2. shared = ECDH(ephemeral private, drop public)                    (32 bytes)
 *   3. key    = HKDF-SHA256(ikm = shared, salt = empty, info = DROP_INFO) (256 bits)
 *   4. ciphertext = AES-256-GCM(key, iv = 12 random bytes, aad = providerId \0 kind,
 *                               plaintext = UTF-8 JSON of the content)
 *   `kind` is the content kind ("guidance", "library", "skill"), or "library-delta" for a change
 *   to a library already sealed: { upsert: [entries], remove: [ids] }. The kind is in the aad, so
 *   a delta cannot be opened as a whole library, or the other way round.
 *   Envelope: { v: 1, alg, kid, epk: <ephemeral public JWK>, iv, ciphertext }
 * `kid` names the drop key the envelope was made for, so the box can say "this envelope was made
 * for a different (older) box" instead of a vague failure.
 */

export const DROP_ALG = "ECDH-ES+HKDF-SHA256+A256GCM";
export const DROP_INFO = "allspice-sealed-box/drop/v1";

export type ContentKind = "guidance" | "library" | "skill";

/** What an envelope may hold: a whole piece of content, or a delta against a sealed library. */
export type EnvelopeKind = ContentKind | "library-delta";

export type EcPublicJwk = { kty: "EC"; crv: "P-256"; x: string; y: string };

export type DropEnvelope = {
  v: 1;
  alg: typeof DROP_ALG;
  kid: string;
  epk: EcPublicJwk;
  iv: string;
  ciphertext: string;
};

const encoder = new TextEncoder();

export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("not base64url");
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Additional authenticated data: binds the envelope to one provider and one kind of content. */
export function dropAad(providerId: string, kind: EnvelopeKind): Uint8Array<ArrayBuffer> {
  return encoder.encode(`${providerId}\0${kind}`);
}

/** The drop key's id: base64url SHA-256 of its uncompressed public point (0x04 || x || y). */
export async function dropKeyId(dropKey: EcPublicJwk): Promise<string> {
  const point = new Uint8Array(65);
  point[0] = 4;
  point.set(fromBase64Url(dropKey.x), 1);
  point.set(fromBase64Url(dropKey.y), 33);
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", point)));
}

/** Derive the AES-256-GCM key both sides use. Exported so the box uses the very same steps. */
export async function deriveDropAesKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
  usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  const shared = await crypto.subtle.deriveBits(
    { name: "ECDH", public: publicKey },
    privateKey,
    256,
  );
  const hkdfKey = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(DROP_INFO) },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    [usage],
  );
}

/**
 * Encrypt `content` (any JSON value: the guidance entries, the library, a library delta or the
 * skill) for the box whose drop public key is `dropKey` (the `dropKey.jwk` field of the box's
 * `/v1/identity`).
 */
export async function encryptForBox(
  dropKey: EcPublicJwk,
  providerId: string,
  kind: EnvelopeKind,
  content: unknown,
): Promise<DropEnvelope> {
  const boxKey = await crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: dropKey.x, y: dropKey.y, ext: true },
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const ephemeral = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const aesKey = await deriveDropAesKey(ephemeral.privateKey, boxKey, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: dropAad(providerId, kind) },
    aesKey,
    encoder.encode(JSON.stringify(content)),
  );
  const epk = (await crypto.subtle.exportKey("jwk", ephemeral.publicKey)) as JsonWebKey;
  return {
    v: 1,
    alg: DROP_ALG,
    kid: await dropKeyId(dropKey),
    epk: { kty: "EC", crv: "P-256", x: epk.x ?? "", y: epk.y ?? "" },
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext)),
  };
}
