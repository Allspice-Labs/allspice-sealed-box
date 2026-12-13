/**
 * Caller tokens: how the box knows a request comes from Allspice's API and for which provider.
 *
 * Format: base64url(JSON claims) "." base64url(Ed25519 signature over the first part's ASCII),
 * and from 0.4.0 optionally "." base64url(ML-DSA-65 signature over the same first part). When
 * the box is given CALLER_MLDSA_PUBLIC_KEY, the third part is required and must be valid as well
 * as the Ed25519 one (a hybrid token: forging it needs both keys). Without that key the box
 * checks the Ed25519 part as before and ignores a third part.
 * Claims: { purpose: "seal" | "ask" | "receipt" | "skill_run", providerId, runId?, spaceId?,
 * itemId?, exp } where `exp` is in seconds since 1970. `itemId` (a library or skill id, used for
 * counting) is optional; when present it must equal the request body's `itemId`. The box holds only the API's public key (CALLER_PUBLIC_KEY), so it
 * can check tokens but never make them. Tokens live at most five minutes.
 *
 * This guards the box's routes against other software on Allspice's network; it is not what keeps
 * content private (that is the key rule plus the fact that no route returns content).
 */
import { fromBase64Url, toBase64Url } from "../client/encrypt-for-box.ts";
import { MLDSA_ALG } from "../client/verify.ts";
import { BoxError } from "../errors.ts";

export type Purpose = "seal" | "ask" | "receipt" | "skill_run";

export type CallerClaims = {
  purpose: Purpose;
  providerId: string;
  runId?: string;
  spaceId?: string;
  itemId?: string;
  exp: number;
};

export const MAX_TOKEN_LIFETIME_SECONDS = 300;
const ID = /^[A-Za-z0-9_-]{1,64}$/;

export async function importCallerPublicKey(rawBase64Url: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", fromBase64Url(rawBase64Url), { name: "Ed25519" }, false, [
    "verify",
  ]);
}

/** 0.4.0: base64url of the 1952-byte raw ML-DSA-65 public key. */
export const MLDSA_PUBLIC_KEY_CHARS = 2603;
/** Claims, Ed25519 signature, and from 0.4.0 an optional ML-DSA-65 signature (3309 bytes). */
const TOKEN = /^([A-Za-z0-9_-]{1,2048})\.([A-Za-z0-9_-]{86})(?:\.([A-Za-z0-9_-]{4412}))?$/;

/** 0.4.0: CALLER_MLDSA_PUBLIC_KEY (raw ML-DSA-65 public key, base64url) as a key. */
export async function importCallerMldsaPublicKey(rawBase64Url: string): Promise<CryptoKey> {
  if (rawBase64Url.length !== MLDSA_PUBLIC_KEY_CHARS) throw new Error("not an ML-DSA-65 key");
  return (
    crypto.subtle as unknown as {
      importKey(
        format: "raw-public",
        keyData: Uint8Array<ArrayBuffer>,
        algorithm: { name: string },
        extractable: boolean,
        usages: KeyUsage[],
      ): Promise<CryptoKey>;
    }
  ).importKey("raw-public", fromBase64Url(rawBase64Url), { name: MLDSA_ALG }, false, ["verify"]);
}

/**
 * For tests and for Allspice's API to copy: signs claims with the API's Ed25519 private key, and
 * with its ML-DSA-65 private key too when given one (0.4.0).
 */
export async function signCallerToken(
  privateKey: CryptoKey,
  claims: CallerClaims,
  mldsaPrivateKey?: CryptoKey,
): Promise<string> {
  const body = toBase64Url(new TextEncoder().encode(JSON.stringify(claims)));
  const bytes = new TextEncoder().encode(body);
  const signature = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, bytes);
  const token = `${body}.${toBase64Url(new Uint8Array(signature))}`;
  if (!mldsaPrivateKey) return token;
  const mldsa = await crypto.subtle.sign({ name: MLDSA_ALG }, mldsaPrivateKey, bytes);
  return `${token}.${toBase64Url(new Uint8Array(mldsa))}`;
}

/**
 * Checks the signature (both signatures when `mldsaPublicKey` is given), lifetime (not expired, not more than five minutes ahead), purpose, provider
 * and, when the token names one, the item. Returns the claims, or throws a BoxError with the
 * reason code.
 */
export async function verifyCallerToken(
  publicKey: CryptoKey,
  token: string | undefined,
  expected: { purpose: Purpose; providerId: string; itemId?: string | undefined },
  now: Date = new Date(),
  mldsaPublicKey: CryptoKey | null = null,
): Promise<CallerClaims> {
  const match = TOKEN.exec(token ?? "");
  if (!match) throw new BoxError("unauthorized");
  const [, body, signature, mldsa] = match as unknown as [string, string, string, string?];
  const bytes = new TextEncoder().encode(body);
  const valid = await crypto.subtle
    .verify({ name: "Ed25519" }, publicKey, fromBase64Url(signature), bytes)
    .catch(() => false);
  if (!valid) throw new BoxError("unauthorized");
  // 0.4.0: with CALLER_MLDSA_PUBLIC_KEY set, the ML-DSA-65 part is required too.
  if (mldsaPublicKey) {
    const validMldsa =
      mldsa !== undefined &&
      (await crypto.subtle
        .verify({ name: MLDSA_ALG }, mldsaPublicKey, fromBase64Url(mldsa), bytes)
        .catch(() => false));
    if (!validMldsa) throw new BoxError("unauthorized");
  }
  let claims: CallerClaims;
  try {
    claims = JSON.parse(new TextDecoder().decode(fromBase64Url(body))) as CallerClaims;
  } catch {
    throw new BoxError("unauthorized");
  }
  if (
    typeof claims !== "object" ||
    claims === null ||
    typeof claims.exp !== "number" ||
    typeof claims.providerId !== "string" ||
    (claims.runId !== undefined && !ID.test(claims.runId)) ||
    (claims.spaceId !== undefined && !ID.test(claims.spaceId)) ||
    (claims.itemId !== undefined && !ID.test(claims.itemId))
  )
    throw new BoxError("unauthorized");
  const nowSeconds = now.getTime() / 1000;
  if (claims.exp <= nowSeconds || claims.exp > nowSeconds + MAX_TOKEN_LIFETIME_SECONDS)
    throw new BoxError("token_expired");
  if (claims.purpose !== expected.purpose) throw new BoxError("wrong_purpose");
  if (claims.providerId !== expected.providerId) throw new BoxError("wrong_provider");
  if (claims.itemId !== undefined && claims.itemId !== expected.itemId)
    throw new BoxError("wrong_item");
  return claims;
}
