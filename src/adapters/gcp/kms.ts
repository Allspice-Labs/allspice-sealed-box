/**
 * Cloud KMS through its REST API, authenticated ONLY with the federated token from the
 * attestation (tokens.ts, token 2). The VM's own service account has no role on provider keys,
 * so if the image changes, or the box runs anywhere other than Confidential Space, these calls
 * fail. Only data keys and their associated data go to KMS, never content.
 *
 * Every request and answer carries a CRC32C checksum, which KMS checks and the box checks back, so a
 * damaged key is caught. Calls retry on network errors, 429 and 5xx, and once on a stale token.
 *
 * Calls use the federated token directly, with no `x-goog-user-project` header: the key's role is
 * granted to the identity pool's principalSet (direct resource access). If a quota project is
 * ever required, it must be the fixed KEYS_PROJECT, never a value from the environment.
 * https://docs.cloud.google.com/confidential-computing/confidential-space/docs/create-grant-access-confidential-resources
 */
import { providerKeyName } from "../../config.ts";
import type { Egress } from "../../egress.ts";
import { BoxError } from "../../errors.ts";
import type { KeyService } from "../../ports.ts";
import { crc32c } from "./crc32c.ts";
import { cachedToken, federatedAccessToken } from "./tokens.ts";

const KEY_NAME =
  /^projects\/[a-z0-9-]{6,30}\/locations\/[a-z0-9-]{1,63}\/keyRings\/[A-Za-z0-9_-]{1,63}\/cryptoKeys\/([A-Za-z0-9_-]{1,63})$/;
const ATTEMPTS = 3;

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");

class KmsStatus extends Error {
  readonly status: number;
  constructor(status: number) {
    super(`kms ${status}`);
    this.status = status;
  }
}

export class GcpKeyService implements KeyService {
  private readonly egress: Egress;
  private readonly tokens: ReturnType<typeof cachedToken>;

  constructor(
    egress: Egress,
    wipProviderAudience: string,
    readAttestation?: () => Promise<string>,
  ) {
    this.egress = egress;
    this.tokens = cachedToken(() =>
      federatedAccessToken(egress, wipProviderAudience, readAttestation),
    );
  }

  /** Only keys in the fixed keys project, named after their provider (config.ts). */
  private checkKeyName(keyName: string): void {
    const match = KEY_NAME.exec(keyName);
    if (!match || providerKeyName(match[1] ?? "") !== keyName) throw new BoxError("wrong_key");
  }

  private async call<T>(keyName: string, method: "encrypt" | "decrypt", body: object): Promise<T> {
    let lastError: unknown;
    let refreshed = false;
    for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) {
      if (attempt) await new Promise((resolve) => setTimeout(resolve, 200 * 2 ** (attempt - 1)));
      try {
        const response = await this.egress("kms", `/v1/${keyName}:${method}`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${await this.tokens.get()}`,
            "content-type": "application/json",
          },
          body: JSON.stringify(body),
        });
        if (response.status === 401 && !refreshed) {
          refreshed = true;
          this.tokens.reset();
          attempt -= 1;
          continue;
        }
        if (!response.ok) throw new KmsStatus(response.status);
        return (await response.json()) as T;
      } catch (error) {
        lastError = error;
        if (error instanceof KmsStatus && error.status !== 429 && error.status < 500) break;
      }
    }
    // KMS answers 400 when the ciphertext or associated data do not match: a sealed copy that
    // was moved to another provider or version. Everything else means the key is out of reach.
    if (lastError instanceof KmsStatus && lastError.status === 400)
      throw new BoxError("cannot_open");
    throw new BoxError("key_unavailable", { cause: lastError });
  }

  async wrap(keyName: string, dek: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
    this.checkKeyName(keyName);
    const answer = await this.call<{
      name?: string;
      ciphertext?: string;
      ciphertextCrc32c?: string;
      verifiedPlaintextCrc32c?: boolean;
      verifiedAdditionalAuthenticatedDataCrc32c?: boolean;
    }>(keyName, "encrypt", {
      plaintext: b64(dek),
      plaintextCrc32c: String(crc32c(dek)),
      additionalAuthenticatedData: b64(aad),
      additionalAuthenticatedDataCrc32c: String(crc32c(aad)),
    });
    if (!answer.verifiedPlaintextCrc32c || !answer.verifiedAdditionalAuthenticatedDataCrc32c)
      throw new BoxError("key_unavailable");
    if (!answer.name?.startsWith(`${keyName}/cryptoKeyVersions/`))
      throw new BoxError("key_unavailable");
    const ciphertext = new Uint8Array(Buffer.from(answer.ciphertext ?? "", "base64"));
    if (!ciphertext.length || String(crc32c(ciphertext)) !== answer.ciphertextCrc32c)
      throw new BoxError("key_unavailable");
    return ciphertext;
  }

  async unwrap(keyName: string, wrapped: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
    this.checkKeyName(keyName);
    const answer = await this.call<{ plaintext?: string; plaintextCrc32c?: string }>(
      keyName,
      "decrypt",
      {
        ciphertext: b64(wrapped),
        ciphertextCrc32c: String(crc32c(wrapped)),
        additionalAuthenticatedData: b64(aad),
        additionalAuthenticatedDataCrc32c: String(crc32c(aad)),
      },
    );
    const plaintext = new Uint8Array(Buffer.from(answer.plaintext ?? "", "base64"));
    if (String(crc32c(plaintext)) !== answer.plaintextCrc32c || plaintext.length !== 32)
      throw new BoxError("key_unavailable");
    return plaintext;
  }
}
