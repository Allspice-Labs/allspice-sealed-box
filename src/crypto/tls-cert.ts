/**
 * The box's TLS identity (0.3.0): a key pair made in memory at start and never stored, and a
 * self-signed X.509 certificate for it, built here with a few lines of DER so the box keeps no
 * dependencies. From 0.4.0 the key is ML-DSA-65 (FIPS 204, OID 2.16.840.1.101.3.4.3.18), so the
 * certificate's signature is post-quantum too; 0.3.0 used Ed25519.
 *
 * Nobody checks this certificate against a certificate authority. Allspice's API pins the key
 * instead: `/v1/identity` lists `tlsKey.spkiSha256`, the base64url SHA-256 of the key's
 * SubjectPublicKeyInfo, and the box puts the hex form of that hash in its attestation nonces, so
 * Google's attestation says "this TLS key was made inside this image". The API checks that the
 * key its connection presented is that key (Allspice's API).
 *
 * The private key stays a Node KeyObject; TLS needs it as PEM in memory, which never leaves the
 * process. Key exchange protects the traffic, and that is post-quantum (X25519MLKEM768, the only
 * group the server accepts); the ML-DSA-65 signature in the handshake proves the box's identity.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";

export type TlsIdentity = {
  alg: "ML-DSA-65";
  keyPem: string;
  certPem: string;
  /** base64url SHA-256 of the DER SubjectPublicKeyInfo. */
  spkiSha256: string;
  /** The attestation nonce for the key: lowercase hex of the same hash. */
  nonce: string;
};

function length(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), length(body.length), body]);
}

const seq = (...parts: Buffer[]) => tlv(0x30, ...parts);
const set = (...parts: Buffer[]) => tlv(0x31, ...parts);
// OID 2.16.840.1.101.3.4.3.18 (ML-DSA-65, no parameters) and 2.5.4.3 (commonName), pre-encoded.
const MLDSA65_ALG = seq(Buffer.from("0609608648016503040312", "hex"));
const COMMON_NAME = Buffer.from("0603550403", "hex");

function utcTime(date: Date): Buffer {
  // UTCTime: YYMMDDHHMMSSZ, valid for years 1950 to 2049.
  const text = date.toISOString().replace(/[-:T]/g, "").slice(2, 14);
  return tlv(0x17, Buffer.from(`${text}Z`, "ascii"));
}

function positiveInteger(bytes: Buffer): Buffer {
  const body = (bytes[0] ?? 0) & 0x80 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes;
  return tlv(0x02, body);
}

function pem(label: string, der: Buffer): string {
  const lines = der.toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

/** A fresh TLS key and its self-signed certificate (X.509 v1, CN allspice-sealed-box). */
export function makeTlsIdentity(now = new Date()): TlsIdentity {
  const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-65");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const name = seq(set(seq(COMMON_NAME, tlv(0x0c, Buffer.from("allspice-sealed-box", "utf8")))));
  const notBefore = new Date(now.getTime() - 3_600_000);
  // A year is plenty: the key dies with the process, and nobody checks the dates.
  const notAfter = new Date(now.getTime() + 365 * 86_400_000);
  const tbs = seq(
    positiveInteger(randomBytes(16)),
    MLDSA65_ALG,
    name,
    seq(utcTime(notBefore), utcTime(notAfter)),
    name,
    spki,
  );
  const signature = sign(null, tbs, privateKey);
  const certificate = seq(tbs, MLDSA65_ALG, tlv(0x03, Buffer.from([0]), signature));
  const hash = createHash("sha256").update(spki).digest();
  return {
    alg: "ML-DSA-65",
    keyPem: privateKey.export({ format: "pem", type: "pkcs8" }) as string,
    certPem: pem("CERTIFICATE", certificate),
    spkiSha256: hash.toString("base64url"),
    nonce: hash.toString("hex"),
  };
}
