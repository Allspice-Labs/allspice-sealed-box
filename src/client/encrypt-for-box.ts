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
 *
 * Format, version 2 (0.3.0): hybrid post-quantum. The box also has an ML-KEM-768 key pair (FIPS
 * 203), listed as `dropKey.hybrid` in `/v1/identity`, so a recorded envelope stays closed even to
 * someone who can one day break P-256 with a quantum computer, and stays closed to anyone who can
 * break ML-KEM alone.
 *   1. As version 1: ecdh = ECDH(fresh ephemeral P-256 private, drop P-256 public)   (32 bytes)
 *   2. (kem, kemCiphertext) = ML-KEM-768.Encapsulate(drop ML-KEM public)            (32, 1088 bytes)
 *   3. key = HKDF-SHA256(ikm = ecdh || kem, salt = empty,
 *                        info = "allspice-sealed-box/drop/v2" \0 kid \0
 *                               SHA-256(epk point || kemCiphertext))
 *      The info binds both keys (through `kid`) and both ciphertexts (through their hash; WebCrypto
 *      caps HKDF info at 1024 bytes), so neither half can be swapped out on its own.
 *   4. ciphertext as version 1 (AES-256-GCM, same aad).
 *   `kid` = base64url SHA-256(P-256 uncompressed point || ML-KEM-768 public key).
 *   Envelope: { v: 2, alg, kid, epk, kem: <ML-KEM ciphertext>, iv, ciphertext }
 * encryptForBox makes version 2 when it is given the box's hybrid key and this browser (or Node)
 * has ML-KEM-768 in WebCrypto, and version 1 otherwise; it never fails for lack of ML-KEM. The box
 * opens both.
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

export const DROP_ALG_V2 = "ECDH-ES+ML-KEM-768+HKDF-SHA256+A256GCM";
export const DROP_INFO_V2 = "allspice-sealed-box/drop/v2";
export const KEM_ALG = "ML-KEM-768";

/** The box's hybrid drop key, as `/v1/identity` lists it in `dropKey.hybrid`. */
export type HybridDropKey = {
  alg: typeof DROP_ALG_V2;
  kid: string;
  /** base64url of the raw ML-KEM-768 public key (1184 bytes). */
  kem: { alg: typeof KEM_ALG; publicKey: string };
};

export type DropEnvelopeV2 = {
  v: 2;
  alg: typeof DROP_ALG_V2;
  kid: string;
  epk: EcPublicJwk;
  /** base64url of the ML-KEM-768 ciphertext (1088 bytes). */
  kem: string;
  iv: string;
  ciphertext: string;
};

export type AnyDropEnvelope = DropEnvelope | DropEnvelopeV2;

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

/** The uncompressed P-256 point (0x04 || x || y) of a public JWK. */
export function ecPoint(jwk: { x: string; y: string }): Uint8Array<ArrayBuffer> {
  const point = new Uint8Array(65);
  point[0] = 4;
  point.set(fromBase64Url(jwk.x), 1);
  point.set(fromBase64Url(jwk.y), 33);
  return point;
}

/** The hybrid drop key's id: base64url SHA-256(P-256 point || ML-KEM-768 public key). */
export async function hybridKeyId(dropKey: EcPublicJwk, kemPublicKey: string): Promise<string> {
  const kem = fromBase64Url(kemPublicKey);
  const bytes = new Uint8Array(65 + kem.length);
  bytes.set(ecPoint(dropKey), 0);
  bytes.set(kem, 65);
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

/** WebCrypto's ML-KEM calls (2025 "modern algorithms"), which older TypeScript libs don't name. */
type KemSubtle = {
  importKey(
    format: "raw-public",
    keyData: Uint8Array<ArrayBuffer>,
    algorithm: { name: string },
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKey>;
  encapsulateBits(
    algorithm: { name: string },
    key: CryptoKey,
  ): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer }>;
  decapsulateBits(
    algorithm: { name: string },
    key: CryptoKey,
    ciphertext: Uint8Array<ArrayBuffer>,
  ): Promise<ArrayBuffer>;
};

export function kemSubtle(): KemSubtle {
  return crypto.subtle as unknown as KemSubtle;
}

/** ML-KEM-768 encapsulation to `publicKey`, or null where WebCrypto has no ML-KEM. */
async function kemEncapsulate(
  publicKey: string,
): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer } | null> {
  try {
    const subtle = kemSubtle();
    if (typeof subtle.encapsulateBits !== "function") return null;
    const key = await subtle.importKey(
      "raw-public",
      fromBase64Url(publicKey),
      { name: KEM_ALG },
      true,
      ["encapsulateBits"],
    );
    return await subtle.encapsulateBits({ name: KEM_ALG }, key);
  } catch {
    return null;
  }
}

/** The version 2 HKDF info: DROP_INFO_V2 \0 kid \0 SHA-256(epk point || ML-KEM ciphertext). */
export async function hybridInfo(
  kid: string,
  epk: { x: string; y: string },
  kemCiphertext: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const both = new Uint8Array(65 + kemCiphertext.length);
  both.set(ecPoint(epk), 0);
  both.set(kemCiphertext, 65);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", both));
  const head = encoder.encode(`${DROP_INFO_V2}\0${kid}\0`);
  const info = new Uint8Array(head.length + hash.length);
  info.set(head, 0);
  info.set(hash, head.length);
  return info;
}

/** The version 2 AES-256-GCM key from both shared secrets. The box uses the very same steps. */
export async function deriveHybridAesKey(
  ecdhShared: ArrayBuffer,
  kemShared: ArrayBuffer,
  info: Uint8Array<ArrayBuffer>,
  usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  const ikm = new Uint8Array(ecdhShared.byteLength + kemShared.byteLength);
  ikm.set(new Uint8Array(ecdhShared), 0);
  ikm.set(new Uint8Array(kemShared), ecdhShared.byteLength);
  const hkdfKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    [usage],
  );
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
 * `/v1/identity`). Pass `hybrid` (its `dropKey.hybrid`, box 0.3.0 and later) to get a version 2,
 * post-quantum envelope where this runtime has ML-KEM-768; without it, or without ML-KEM, the
 * envelope is version 1.
 */
export async function encryptForBox(
  dropKey: EcPublicJwk,
  providerId: string,
  kind: EnvelopeKind,
  content: unknown,
  hybrid?: HybridDropKey | null,
): Promise<AnyDropEnvelope> {
  if (hybrid?.alg === DROP_ALG_V2 && hybrid.kem?.alg === KEM_ALG) {
    const kem = await kemEncapsulate(hybrid.kem.publicKey);
    if (kem) return encryptHybrid(dropKey, hybrid.kem.publicKey, kem, providerId, kind, content);
  }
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

async function encryptHybrid(
  dropKey: EcPublicJwk,
  kemPublicKey: string,
  kem: { sharedKey: ArrayBuffer; ciphertext: ArrayBuffer },
  providerId: string,
  kind: EnvelopeKind,
  content: unknown,
): Promise<DropEnvelopeV2> {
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
  const ecdh = await crypto.subtle.deriveBits(
    { name: "ECDH", public: boxKey },
    ephemeral.privateKey,
    256,
  );
  const jwk = (await crypto.subtle.exportKey("jwk", ephemeral.publicKey)) as JsonWebKey;
  const epk: EcPublicJwk = { kty: "EC", crv: "P-256", x: jwk.x ?? "", y: jwk.y ?? "" };
  const kid = await hybridKeyId(dropKey, kemPublicKey);
  const kemCiphertext = new Uint8Array(kem.ciphertext);
  const aesKey = await deriveHybridAesKey(
    ecdh,
    kem.sharedKey,
    await hybridInfo(kid, epk, kemCiphertext),
    "encrypt",
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: dropAad(providerId, kind) },
    aesKey,
    encoder.encode(JSON.stringify(content)),
  );
  return {
    v: 2,
    alg: DROP_ALG_V2,
    kid,
    epk,
    kem: toBase64Url(kemCiphertext),
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext)),
  };
}
