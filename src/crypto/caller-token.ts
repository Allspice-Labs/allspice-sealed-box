/**
 * Caller tokens: how the box knows a request comes from Allspice's API and for which provider.
 *
 * Format: base64url(JSON claims) "." base64url(Ed25519 signature over the first part's ASCII).
 * Claims: { purpose: "seal" | "ask" | "receipt" | "skill_run", providerId, runId?, spaceId?,
 * itemId?, exp } where `exp` is in seconds since 1970. `itemId` (a library or skill id, used for
 * counting) is optional; when present it must equal the request body's `itemId`. The box holds only the API's public key (CALLER_PUBLIC_KEY), so it
 * can check tokens but never make them. Tokens live at most five minutes.
 *
 * This guards the box's routes against other software on Allspice's network; it is not what keeps
 * content private (that is the key rule plus the fact that no route returns content).
 */
import { fromBase64Url, toBase64Url } from "../client/encrypt-for-box.ts";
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

/** For tests and for Allspice's API to copy: signs claims with the API's Ed25519 private key. */
export async function signCallerToken(
  privateKey: CryptoKey,
  claims: CallerClaims,
): Promise<string> {
  const body = toBase64Url(new TextEncoder().encode(JSON.stringify(claims)));
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    new TextEncoder().encode(body),
  );
  return `${body}.${toBase64Url(new Uint8Array(signature))}`;
}

/**
 * Checks signature, lifetime (not expired, not more than five minutes ahead), purpose, provider
 * and, when the token names one, the item. Returns the claims, or throws a BoxError with the
 * reason code.
 */
export async function verifyCallerToken(
  publicKey: CryptoKey,
  token: string | undefined,
  expected: { purpose: Purpose; providerId: string; itemId?: string | undefined },
  now: Date = new Date(),
): Promise<CallerClaims> {
  const match = /^([A-Za-z0-9_-]{1,2048})\.([A-Za-z0-9_-]{86})$/.exec(token ?? "");
  if (!match) throw new BoxError("unauthorized");
  const [, body, signature] = match as unknown as [string, string, string];
  const valid = await crypto.subtle
    .verify(
      { name: "Ed25519" },
      publicKey,
      fromBase64Url(signature),
      new TextEncoder().encode(body),
    )
    .catch(() => false);
  if (!valid) throw new BoxError("unauthorized");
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
