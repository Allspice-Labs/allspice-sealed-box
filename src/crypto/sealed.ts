/**
 * The sealed copy: what Allspice's database stores. Allspice can keep and back it up, but cannot
 * open it: the data key (DEK) inside is wrapped by the provider's Cloud KMS key, and that key only
 * unwraps for an attested box image (see README, "Trust model").
 *
 *   DEK        = 32 random bytes, used once
 *   ciphertext = AES-256-GCM(DEK, iv = 12 random bytes, aad, UTF-8 JSON of the content)
 *   wrappedDek = KeyService.wrap(keyName, DEK, aad)       (Cloud KMS encrypt, same aad)
 *   aad        = "allspice-sealed/v1" \0 providerId \0 kind \0 versionId
 *
 * The aad ties the copy to one provider, kind and version: a copy pasted under another provider
 * or version fails to open, at KMS and again at AES-GCM.
 * Shape: { v: 1, keyName, wrappedDek, iv, ciphertext }, binary fields base64url.
 */
import { type ContentKind, fromBase64Url, toBase64Url } from "../client/encrypt-for-box.ts";
import { BoxError } from "../errors.ts";
import type { KeyService } from "../ports.ts";

export type SealedCopy = {
  v: 1;
  keyName: string;
  wrappedDek: string;
  iv: string;
  ciphertext: string;
};

export type SealContext = { providerId: string; kind: ContentKind; versionId: string };

export const VERSION_ID = /^[A-Za-z0-9_-]{1,64}$/;

export function sealedAad({ providerId, kind, versionId }: SealContext): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(`allspice-sealed/v1\0${providerId}\0${kind}\0${versionId}`);
}

export async function seal(
  keys: KeyService,
  keyName: string,
  context: SealContext,
  content: unknown,
): Promise<SealedCopy> {
  const dek = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = sealedAad(context);
  try {
    const aesKey = await crypto.subtle.importKey("raw", dek, "AES-GCM", false, ["encrypt"]);
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      aesKey,
      new TextEncoder().encode(JSON.stringify(content)),
    );
    let wrapped: Uint8Array;
    try {
      wrapped = await keys.wrap(keyName, dek, aad);
    } catch (error) {
      throw new BoxError("key_unavailable", { cause: error });
    }
    return {
      v: 1,
      keyName,
      wrappedDek: toBase64Url(wrapped),
      iv: toBase64Url(iv),
      ciphertext: toBase64Url(new Uint8Array(ciphertext)),
    };
  } finally {
    dek.fill(0);
  }
}

/** Ciphertext size caps, in base64url characters: guidance and skills are small, libraries not. */
export const MAX_SEALED_CHARS = 2_000_000;
export const MAX_SEALED_LIBRARY_CHARS = 64_000_000;

export function parseSealedCopy(value: unknown, maxChars = MAX_SEALED_CHARS): SealedCopy {
  const s = value as Partial<SealedCopy> | null;
  const b64 = (field: unknown, max: number) =>
    typeof field === "string" && field.length <= max && /^[A-Za-z0-9_-]+$/.test(field);
  if (
    s?.v !== 1 ||
    typeof s.keyName !== "string" ||
    !b64(s.wrappedDek, MAX_SEALED_CHARS) ||
    !b64(s.iv, MAX_SEALED_CHARS) ||
    !b64(s.ciphertext, maxChars)
  )
    throw new BoxError("bad_request");
  return s as SealedCopy;
}

export async function openSealed(
  keys: KeyService,
  sealed: SealedCopy,
  context: SealContext,
): Promise<unknown> {
  const aad = sealedAad(context);
  let dek: Uint8Array;
  try {
    dek = await keys.unwrap(sealed.keyName, fromBase64Url(sealed.wrappedDek), aad);
  } catch (error) {
    // A wrong aad and an unreachable key look alike from outside; say which in the code.
    if (error instanceof BoxError) throw error;
    throw new BoxError("key_unavailable", { cause: error });
  }
  let text: string;
  try {
    const aesKey = await crypto.subtle.importKey("raw", new Uint8Array(dek), "AES-GCM", false, [
      "decrypt",
    ]);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64Url(sealed.iv), additionalData: aad },
      aesKey,
      fromBase64Url(sealed.ciphertext),
    );
    text = new TextDecoder("utf-8", { fatal: true }).decode(plain);
  } catch (error) {
    throw new BoxError("cannot_open", { cause: error });
  } finally {
    dek.fill(0);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new BoxError("cannot_open");
  }
}
