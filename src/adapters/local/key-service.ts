/**
 * Local stand-in for Cloud KMS, for development and tests only. The production entry point
 * (src/main.ts) never builds it. Wraps data keys with AES-256-GCM under a master key held in
 * memory; the key name is bound into the associated data, as Cloud KMS binds a wrap to its key.
 */
import { BoxError } from "../../errors.ts";
import type { KeyService } from "../../ports.ts";

export class LocalKeyService implements KeyService {
  private readonly masterKey: Promise<CryptoKey>;

  constructor(masterKey: Uint8Array) {
    if (masterKey.length !== 32) throw new Error("local master key must be 32 bytes");
    this.masterKey = crypto.subtle.importKey("raw", new Uint8Array(masterKey), "AES-GCM", false, [
      "encrypt",
      "decrypt",
    ]);
  }

  private aad(keyName: string, aad: Uint8Array): Uint8Array<ArrayBuffer> {
    const name = new TextEncoder().encode(`${keyName}\0`);
    const out = new Uint8Array(name.length + aad.length);
    out.set(name);
    out.set(aad, name.length);
    return out;
  }

  async wrap(keyName: string, dek: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: this.aad(keyName, aad) },
      await this.masterKey,
      new Uint8Array(dek),
    );
    const out = new Uint8Array(12 + ciphertext.byteLength);
    out.set(iv);
    out.set(new Uint8Array(ciphertext), 12);
    return out;
  }

  async unwrap(keyName: string, wrapped: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
    try {
      const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: wrapped.slice(0, 12), additionalData: this.aad(keyName, aad) },
        await this.masterKey,
        wrapped.slice(12),
      );
      return new Uint8Array(plain);
    } catch (error) {
      throw new BoxError("cannot_open", { cause: error });
    }
  }
}
