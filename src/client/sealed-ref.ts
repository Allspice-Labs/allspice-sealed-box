/**
 * Sending a sealed copy by reference. A library's sealed copy can be tens of megabytes, so after
 * the first call Allspice's API may send `sealedRef: { versionId, digest }` in place of `sealed`
 * on /v1/ask and /v1/skill/run. If the box still has that copy open (it keeps opened content
 * for at most five minutes), it uses it; otherwise it answers `{ needSealed: true }` and the
 * caller sends the call again once with the full `sealed`.
 *
 *   digest = base64url(SHA-256(UTF-8(wrappedDek + "\0" + ciphertext)))
 *
 * The same value keys the box's cache of opened content (with the kind, provider id and version
 * id, so a reference only ever reaches content opened for that same provider and version). Runs
 * unchanged in a browser or in Node 24.
 */
import { toBase64Url } from "./encrypt-for-box.ts";

export type SealedRef = { versionId: string; digest: string };

export async function sealedDigest(sealed: {
  wrappedDek: string;
  ciphertext: string;
}): Promise<string> {
  const bytes = new TextEncoder().encode(`${sealed.wrappedDek}\0${sealed.ciphertext}`);
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

export async function sealedRef(
  versionId: string,
  sealed: { wrappedDek: string; ciphertext: string },
): Promise<SealedRef> {
  return { versionId, digest: await sealedDigest(sealed) };
}
