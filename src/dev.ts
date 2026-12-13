/**
 * Local development entry point (`pnpm dev`). Uses the local adapters: an in-memory master key
 * instead of Cloud KMS, no attestation, a fake model and a fake audit log. Not part of the
 * production image's command, and it reads its own variables (never the production image's).
 *
 *   DEV_MASTER_KEY     base64url 32 bytes; random per start if unset (sealed copies then die
 *                      with the process).
 *   DEV_CALLER_PUBLIC_KEY  base64url raw Ed25519 key; if unset, a key pair is made and a
 *                      ready-to-use caller private key (PKCS#8, base64url) is printed once.
 *   DEV_CALLER_MLDSA_PUBLIC_KEY  optional, base64url raw ML-DSA-65 key (0.4.0); when set, caller
 *                      tokens must carry an ML-DSA-65 signature too, as with CALLER_MLDSA_PUBLIC_KEY.
 */
import { LocalAttestor } from "./adapters/local/attestor.ts";
import { LocalAuditLogReader } from "./adapters/local/audit-log.ts";
import { LocalKeyService } from "./adapters/local/key-service.ts";
import { LocalModel } from "./adapters/local/model.ts";
import { fromBase64Url, toBase64Url } from "./client/encrypt-for-box.ts";
import { DEFAULT_LIMITS } from "./config.ts";
import { importCallerMldsaPublicKey, importCallerPublicKey } from "./crypto/caller-token.ts";
import { installCrashGuards, runBox } from "./run.ts";

installCrashGuards();
const masterKey = process.env.DEV_MASTER_KEY
  ? fromBase64Url(process.env.DEV_MASTER_KEY)
  : crypto.getRandomValues(new Uint8Array(32));

let callerPublicKey: CryptoKey;
if (process.env.DEV_CALLER_PUBLIC_KEY) {
  callerPublicKey = await importCallerPublicKey(process.env.DEV_CALLER_PUBLIC_KEY);
} else {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  callerPublicKey = pair.publicKey;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  // Development only: a throwaway key so you can sign caller tokens against this local box.
  process.stderr.write(`dev caller private key (pkcs8, base64url): ${toBase64Url(pkcs8)}\n`);
}

await runBox(
  {
    adapters: {
      keys: new LocalKeyService(masterKey),
      attestor: new LocalAttestor(),
      model: new LocalModel(),
      auditLog: new LocalAuditLogReader(),
    },
    callerPublicKey,
    callerMldsaPublicKey: process.env.DEV_CALLER_MLDSA_PUBLIC_KEY
      ? await importCallerMldsaPublicKey(process.env.DEV_CALLER_MLDSA_PUBLIC_KEY)
      : null,
    limits: DEFAULT_LIMITS,
  },
  "local",
);
