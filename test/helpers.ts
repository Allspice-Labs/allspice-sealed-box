import { LocalAttestor } from "../src/adapters/local/attestor.ts";
import { LocalAuditLogReader } from "../src/adapters/local/audit-log.ts";
import { LocalKeyService } from "../src/adapters/local/key-service.ts";
import {
  type Embed,
  LocalModel,
  type Respond,
  type RespondWithTools,
} from "../src/adapters/local/model.ts";
import { Box } from "../src/box/box.ts";
import { type EnvelopeKind, encryptForBox, toBase64Url } from "../src/client/encrypt-for-box.ts";
import { DEFAULT_LIMITS, type Limits, providerKeyName } from "../src/config.ts";
import { type CallerClaims, signCallerToken } from "../src/crypto/caller-token.ts";
import type { Attestor, KeyRuleChange } from "../src/ports.ts";

export const PROVIDER = "acme-hosting";
export const KEY = providerKeyName(PROVIDER);

export const GUIDANCE = {
  entries: [
    {
      id: "cache-plugins",
      text: "Run only one caching plugin at a time because two page caches fight over the same files and can serve stale or broken pages to readers.",
      appliesWhen: "The customer asks about caching plugins, speed plugins or a slow site.",
      updated: "2026-10-02",
    },
    {
      id: "plugin-updates",
      text: "Apply plugin updates weekly after taking a full backup, and test checkout on a staging copy before updating the store plugin itself.",
      appliesWhen: "The customer asks about updating plugins or WordPress core.",
      updated: "2026-09-14",
    },
    {
      id: "image-sizes",
      text: "Upload photos at no more than 2000 pixels wide and let the image optimizer create the smaller sizes the theme needs.",
      appliesWhen: "The customer asks about image sizes, photo uploads or page weight.",
      updated: "2026-08-30",
    },
  ],
};

export async function callerKeys() {
  return (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
}

/** 0.4.0: an ML-DSA-65 pair for hybrid caller tokens, made at run time. */
export async function callerMldsaKeys() {
  return (await crypto.subtle.generateKey({ name: "ML-DSA-65" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
}

export function token(
  privateKey: CryptoKey,
  claims: Partial<CallerClaims> & Pick<CallerClaims, "purpose">,
  now = Date.now(),
) {
  return signCallerToken(privateKey, {
    providerId: PROVIDER,
    exp: Math.floor(now / 1000) + 120,
    ...claims,
  });
}

export async function makeBox(
  options: {
    respond?: Respond;
    tools?: RespondWithTools;
    embed?: Embed | "fail";
    limits?: Partial<Limits>;
    changes?: KeyRuleChange[] | "fail";
    attestor?: Attestor;
    now?: () => number;
    caller?: CryptoKeyPair;
    /** 0.4.0: the API's ML-DSA-65 pair; when given, the box requires hybrid caller tokens. */
    callerMldsa?: CryptoKeyPair;
    /** The test KMS fake's master key: pass the same one to a second box to simulate a restart. */
    masterKey?: Uint8Array;
    skillRunStateTtlHours?: number;
  } = {},
) {
  const masterKey = options.masterKey ?? crypto.getRandomValues(new Uint8Array(32));
  const caller = options.caller ?? (await callerKeys());
  const model = new LocalModel(options.respond, {
    ...(options.tools ? { tools: options.tools } : {}),
    ...(options.embed ? { embed: options.embed } : {}),
  });
  const box = await Box.create({
    adapters: {
      keys: new LocalKeyService(masterKey),
      attestor: options.attestor ?? new LocalAttestor(),
      model,
      auditLog: new LocalAuditLogReader(options.changes ?? []),
    },
    callerPublicKey: caller.publicKey,
    callerMldsaPublicKey: options.callerMldsa?.publicKey ?? null,
    limits: { ...DEFAULT_LIMITS, ...options.limits },
    boxVersion: "test",
    ...(options.now ? { now: options.now } : {}),
    ...(options.skillRunStateTtlHours
      ? { skillRunStateTtlHours: options.skillRunStateTtlHours }
      : {}),
  });
  return { box, model, caller, masterKey };
}

/** Seals GUIDANCE (or other content) through the box, as Allspice's API would. */
export async function sealThrough(
  box: Box,
  caller: CryptoKeyPair,
  content: unknown = GUIDANCE,
  kind: "guidance" | "library" | "skill" = "guidance",
  versionId = "v1",
  now = Date.now(),
) {
  const envelope = await encryptForBox(box.keys.drop.jwk, PROVIDER, kind, content);
  return box.seal(await token(caller.privateKey, { purpose: "seal" }, now), {
    providerId: PROVIDER,
    versionId,
    keyName: KEY,
    kind,
    envelope,
  });
}

export const LIBRARY = {
  entries: [
    {
      id: "backup-schedule",
      title: "Backups before every change",
      text: "Take a full site backup, files and database, before any plugin, theme or core update, and keep at least thirty days of daily copies off the server.",
      appliesWhen: "The customer asks about backups, restoring a site or preparing for updates.",
      tags: ["backups", "maintenance"],
      updated: "2026-11-01",
    },
    {
      id: "structured-data",
      title: "Structured data",
      text: "Fill in name, price, availability and reviews in the product markup so search engines can show rich results; leave no required field empty.",
      appliesWhen: "The customer asks about schema markup, rich results or structured data.",
      tags: ["seo", "schema"],
      updated: "2026-10-15",
    },
    {
      id: "slow-admin",
      title: "Slow dashboard",
      text: "A sluggish WordPress dashboard usually means too many admin-side plugins or a heartbeat interval that is too short; trim plugins and lengthen the interval.",
      appliesWhen: "The customer says the WordPress admin area is slow.",
      tags: ["performance"],
      updated: "2026-09-20",
    },
  ],
};

export const SKILL = {
  name: "Plugin audit",
  description: "Checks a site's plugins for known problems.",
  body: "First list every active plugin with the list_plugins tool. Then look up each plugin that touches caching with the check_plugin tool, one call per plugin. Flag any pair of caching plugins that overlap, and finish with a short summary of what to deactivate and why it matters for page speed.",
};

/** Seals a library through the box, whole or as a delta against `base`. */
export async function sealLibrary(
  box: Box,
  caller: CryptoKeyPair,
  content: unknown,
  options: { versionId?: string; base?: { versionId: string; sealed: unknown } } = {},
) {
  const kind: EnvelopeKind = options.base ? "library-delta" : "library";
  const envelope = await encryptForBox(box.keys.drop.jwk, PROVIDER, kind, content);
  return box.seal(await token(caller.privateKey, { purpose: "seal" }), {
    providerId: PROVIDER,
    versionId: options.versionId ?? "lib1",
    keyName: KEY,
    kind: "library",
    envelope,
    ...(options.base ? { base: options.base.sealed, baseVersionId: options.base.versionId } : {}),
  });
}

/** A stand-in for Google's attestation service: an RS256 JWT with Confidential Space claims. */
export async function fakeAttestation() {
  const rsa = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const jwk = {
    ...((await crypto.subtle.exportKey("jwk", rsa.publicKey)) as JsonWebKey),
    kid: "k1",
  };
  const digest = `sha256:${"a".repeat(64)}`;
  const attestor: Attestor = {
    async token(audience, nonces) {
      const enc = (value: object) => toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
      const head = enc({ alg: "RS256", kid: "k1", typ: "JWT" });
      const body = enc({
        iss: "https://confidentialcomputing.googleapis.com",
        aud: audience,
        exp: Math.floor(Date.now() / 1000) + 3600,
        swname: "CONFIDENTIAL_SPACE",
        dbgstat: "disabled-since-boot",
        eat_nonce: nonces,
        submods: { container: { image_digest: digest } },
      });
      const sig = await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        rsa.privateKey,
        new TextEncoder().encode(`${head}.${body}`),
      );
      return `${head}.${body}.${toBase64Url(new Uint8Array(sig))}`;
    },
    async imageDigest() {
      return digest;
    },
  };
  return { attestor, jwks: { keys: [jwk] }, digest };
}
