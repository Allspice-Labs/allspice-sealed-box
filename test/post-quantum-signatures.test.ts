// 0.4.0: ML-DSA-65 receipt signatures, hybrid caller tokens and the 5th attestation nonce.
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  mldsaSupported,
  rawKeyNonce,
  verifyIdentity,
  verifyReceipt,
  verifyReceiptSignatures,
} from "../src/client/verify.ts";
import { gcpConfigFromEnv } from "../src/config.ts";
import {
  importCallerMldsaPublicKey,
  signCallerToken,
  verifyCallerToken,
} from "../src/crypto/caller-token.ts";
import { createBoxServer } from "../src/http/server.ts";
import {
  callerKeys,
  callerMldsaKeys,
  fakeAttestation,
  KEY,
  makeBox,
  PROVIDER,
  sealThrough,
  token,
} from "./helpers.ts";

async function receiptFrom(options: Parameters<typeof makeBox>[0] = {}) {
  const made = await makeBox(options);
  const receipt = await made.box.receipt(
    await token(made.caller.privateKey, { purpose: "receipt" }),
    { providerId: PROVIDER, keyName: KEY, since: "2026-11-01T00:00:00Z" },
  );
  return { ...made, receipt };
}

/** Changes one character of a base64url string (not the last, whose low bits may be unused). */
function flip(text: string, at = 10): string {
  return text.slice(0, at) + (text[at] === "A" ? "B" : "A") + text.slice(at + 1);
}

/** Makes WebCrypto act as a runtime without ML-DSA (an older browser or Node). */
function withoutMlDsa() {
  const isMlDsa = (algorithm: unknown) =>
    (typeof algorithm === "string" ? algorithm : (algorithm as { name?: string })?.name) ===
    "ML-DSA-65";
  const notSupported = () => Promise.reject(new DOMException("no ML-DSA", "NotSupportedError"));
  const subtle = crypto.subtle;
  const importKey = subtle.importKey.bind(subtle);
  const generateKey = subtle.generateKey.bind(subtle);
  vi.spyOn(subtle, "importKey").mockImplementation(((...args: Parameters<typeof importKey>) =>
    isMlDsa(args[2]) ? notSupported() : importKey(...args)) as typeof subtle.importKey);
  vi.spyOn(subtle, "generateKey").mockImplementation(((...args: Parameters<typeof generateKey>) =>
    isMlDsa(args[0]) ? notSupported() : generateKey(...args)) as typeof subtle.generateKey);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ML-DSA-65 receipt key", () => {
  it("is listed in the identity and bound by a fifth nonce", async () => {
    const { attestor, jwks, digest } = await fakeAttestation();
    const { box } = await makeBox({ attestor });
    const identity = await box.identity();
    expect(identity.receiptKey.mldsa.alg).toBe("ML-DSA-65");
    // 1952 raw bytes in base64url.
    expect(identity.receiptKey.mldsa.publicKey).toMatch(/^[A-Za-z0-9_-]{2603}$/);
    expect(identity.tlsKey.alg).toBe("ML-DSA-65");
    expect(box.keys.nonces).toHaveLength(5);
    expect(box.keys.nonces[4]).toBe(await rawKeyNonce(identity.receiptKey.mldsa.publicKey));
    for (const nonce of box.keys.nonces) {
      expect(nonce.length).toBeGreaterThanOrEqual(10);
      expect(nonce.length).toBeLessThanOrEqual(74);
    }
    expect(new Set(box.keys.nonces).size).toBe(5);
    expect(await verifyIdentity(identity, digest, jwks)).toEqual({ ok: true, imageDigest: digest });

    const other = await makeBox();
    const swapped = {
      ...identity,
      receiptKey: { ...identity.receiptKey, mldsa: other.box.keys.receipt.mldsa.publicKey },
    };
    expect(await verifyIdentity(swapped, digest, jwks)).toMatchObject({
      ok: false,
      reason: "ML-DSA receipt key not bound to the attestation",
    });
    // A 0.3.0-shaped identity (no ML-DSA key) still checks.
    const { mldsa: _, ...older } = identity.receiptKey;
    expect(await verifyIdentity({ ...identity, receiptKey: older }, digest, jwks)).toMatchObject({
      ok: true,
    });
  });
});

describe("receipts carry both signatures", () => {
  it("round-trip: both verify, and the Ed25519 check alone still works", async () => {
    const { box, receipt } = await receiptFrom();
    expect(receipt.mldsaSignature).toMatch(/^[A-Za-z0-9_-]{4412}$/);
    const identity = await box.identity();
    expect(await verifyReceiptSignatures(receipt.payload, receipt, identity.receiptKey)).toEqual({
      ok: true,
      ed25519: "valid",
      mldsa: "valid",
    });
    expect(await verifyReceipt(receipt.payload, receipt.signature, identity.receiptKey.jwk)).toBe(
      true,
    );
  });

  it("fails when either signature or the payload is tampered with", async () => {
    const { box, receipt } = await receiptFrom();
    const key = (await box.identity()).receiptKey;
    expect(
      await verifyReceiptSignatures(
        { ...receipt.payload, keyRuleChanges: "couldNotCheck" },
        receipt,
        key,
      ),
    ).toEqual({ ok: false, ed25519: "invalid", mldsa: "invalid" });
    expect(
      await verifyReceiptSignatures(
        receipt.payload,
        { ...receipt, mldsaSignature: flip(receipt.mldsaSignature) },
        key,
      ),
    ).toEqual({ ok: false, ed25519: "valid", mldsa: "invalid" });
    expect(
      await verifyReceiptSignatures(
        receipt.payload,
        { ...receipt, signature: flip(receipt.signature) },
        key,
      ),
    ).toEqual({ ok: false, ed25519: "invalid", mldsa: "valid" });
    const other = await makeBox();
    expect(
      await verifyReceiptSignatures(receipt.payload, receipt, {
        ...key,
        mldsa: other.box.keys.receipt.mldsa.publicKey,
      }),
    ).toMatchObject({ ok: false, mldsa: "invalid" });
  });

  it("fails when one of the ML-DSA key and signature is there without the other", async () => {
    const { box, receipt } = await receiptFrom();
    const key = (await box.identity()).receiptKey;
    expect(
      await verifyReceiptSignatures(receipt.payload, { signature: receipt.signature }, key),
    ).toEqual({ ok: false, ed25519: "valid", mldsa: "missing" });
    expect(
      await verifyReceiptSignatures(receipt.payload, receipt, { jwk: key.jwk, mldsa: null }),
    ).toEqual({ ok: false, ed25519: "valid", mldsa: "missing" });
    // A receipt from a box before 0.4.0: Ed25519 only.
    expect(
      await verifyReceiptSignatures(
        receipt.payload,
        { signature: receipt.signature },
        { jwk: key.jwk },
      ),
    ).toEqual({ ok: true, ed25519: "valid", mldsa: "absent" });
  });

  it("checks only Ed25519 where the runtime has no ML-DSA, without failing", async () => {
    const { box, receipt } = await receiptFrom();
    const key = (await box.identity()).receiptKey;
    withoutMlDsa();
    expect(await mldsaSupported()).toBe(false);
    expect(await verifyReceiptSignatures(receipt.payload, receipt, key)).toEqual({
      ok: true,
      ed25519: "valid",
      mldsa: "unsupported",
    });
    // A bad Ed25519 signature still fails.
    expect(
      await verifyReceiptSignatures(
        receipt.payload,
        { ...receipt, signature: flip(receipt.signature) },
        key,
      ),
    ).toMatchObject({ ok: false, ed25519: "invalid" });
    vi.restoreAllMocks();
    expect(await mldsaSupported()).toBe(true);
  });
});

describe("hybrid caller tokens", async () => {
  const now = new Date("2026-12-12T12:00:00Z");
  const expected = { purpose: "ask" as const, providerId: PROVIDER };
  const ed = await callerKeys();
  const ml = await callerMldsaKeys();
  const claims = { purpose: "ask" as const, providerId: PROVIDER, exp: now.getTime() / 1000 + 60 };

  it("round-trips through the public key the box is given", async () => {
    const raw = new Uint8Array(
      await (
        crypto.subtle as unknown as {
          exportKey(format: "raw-public", key: CryptoKey): Promise<ArrayBuffer>;
        }
      ).exportKey("raw-public", ml.publicKey),
    );
    expect(raw.length).toBe(1952);
    const imported = await importCallerMldsaPublicKey(Buffer.from(raw).toString("base64url"));
    const hybrid = await signCallerToken(ed.privateKey, claims, ml.privateKey);
    expect(hybrid.split(".")).toHaveLength(3);
    await expect(
      verifyCallerToken(ed.publicKey, hybrid, expected, now, imported),
    ).resolves.toMatchObject({ purpose: "ask" });
    await expect(importCallerMldsaPublicKey("AAAA")).rejects.toThrow();
  });

  it("requires a valid ML-DSA part when the box has the ML-DSA key", async () => {
    const classical = await signCallerToken(ed.privateKey, claims);
    await expect(
      verifyCallerToken(ed.publicKey, classical, expected, now, ml.publicKey),
    ).rejects.toMatchObject({ code: "unauthorized" });
    const hybrid = await signCallerToken(ed.privateKey, claims, ml.privateKey);
    const [body, edSig, mlSig] = hybrid.split(".") as [string, string, string];
    await expect(
      verifyCallerToken(
        ed.publicKey,
        `${body}.${edSig}.${flip(mlSig)}`,
        expected,
        now,
        ml.publicKey,
      ),
    ).rejects.toMatchObject({ code: "unauthorized" });
    await expect(
      verifyCallerToken(
        ed.publicKey,
        `${body}.${flip(edSig)}.${mlSig}`,
        expected,
        now,
        ml.publicKey,
      ),
    ).rejects.toMatchObject({ code: "unauthorized" });
    // The ML-DSA part of another token (other claims) doesn't carry over.
    const otherMl = (
      await signCallerToken(ed.privateKey, { ...claims, providerId: "other" }, ml.privateKey)
    ).split(".")[2];
    await expect(
      verifyCallerToken(ed.publicKey, `${body}.${edSig}.${otherMl}`, expected, now, ml.publicKey),
    ).rejects.toMatchObject({ code: "unauthorized" });
    // Signed by another ML-DSA key.
    const stranger = await callerMldsaKeys();
    const forged = await signCallerToken(ed.privateKey, claims, stranger.privateKey);
    await expect(
      verifyCallerToken(ed.publicKey, forged, expected, now, ml.publicKey),
    ).rejects.toMatchObject({ code: "unauthorized" });
    // A third part of the wrong length.
    await expect(
      verifyCallerToken(ed.publicKey, `${body}.${edSig}.${mlSig.slice(1)}`, expected, now, null),
    ).rejects.toMatchObject({ code: "unauthorized" });
  });

  it("behaves as before without the ML-DSA key: the third part is ignored", async () => {
    const classical = await signCallerToken(ed.privateKey, claims);
    const hybrid = await signCallerToken(ed.privateKey, claims, ml.privateKey);
    await expect(verifyCallerToken(ed.publicKey, classical, expected, now)).resolves.toBeTruthy();
    await expect(verifyCallerToken(ed.publicKey, hybrid, expected, now)).resolves.toBeTruthy();
    const [body, edSig, mlSig] = hybrid.split(".") as [string, string, string];
    await expect(
      verifyCallerToken(ed.publicKey, `${body}.${flip(edSig)}.${mlSig}`, expected, now),
    ).rejects.toMatchObject({ code: "unauthorized" });
  });

  it("a box given the key refuses classical tokens and takes hybrid ones, over HTTP too", async () => {
    const caller = await callerKeys();
    const callerMldsa = await callerMldsaKeys();
    const { box } = await makeBox({ caller, callerMldsa });
    await expect(sealThrough(box, caller)).rejects.toMatchObject({ code: "unauthorized" });
    const hybrid = await signCallerToken(
      caller.privateKey,
      { purpose: "receipt", providerId: PROVIDER, exp: Math.floor(Date.now() / 1000) + 120 },
      callerMldsa.privateKey,
    );
    const server = createBoxServer(box);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const post = (bearer: string) =>
        fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/v1/receipt`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${bearer}` },
          body: JSON.stringify({
            providerId: PROVIDER,
            keyName: KEY,
            since: "2026-11-01T00:00:00Z",
          }),
        });
      const ok = await post(hybrid);
      expect(ok.status).toBe(200);
      const body = (await ok.json()) as { mldsaSignature?: string };
      expect(body.mldsaSignature).toBeTypeOf("string");
      const classical = await token(caller.privateKey, { purpose: "receipt" });
      expect((await post(classical)).status).toBe(401);
    } finally {
      server.close();
    }
  });
});

describe("CALLER_MLDSA_PUBLIC_KEY", () => {
  const base = {
    CALLER_PUBLIC_KEY: "A".repeat(43),
    WIP_PROVIDER_AUDIENCE:
      "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool1/providers/prov1",
    VERTEX_PROJECT: "alli-sealed",
  };
  it("is optional, and must be a raw ML-DSA-65 key in base64url when set", () => {
    expect(gcpConfigFromEnv(base).callerMldsaPublicKey).toBeNull();
    expect(gcpConfigFromEnv({ ...base, CALLER_MLDSA_PUBLIC_KEY: " " }).callerMldsaPublicKey).toBe(
      null,
    );
    const key = "A".repeat(2603);
    expect(gcpConfigFromEnv({ ...base, CALLER_MLDSA_PUBLIC_KEY: key }).callerMldsaPublicKey).toBe(
      key,
    );
    expect(() => gcpConfigFromEnv({ ...base, CALLER_MLDSA_PUBLIC_KEY: "A".repeat(43) })).toThrow(
      /CALLER_MLDSA_PUBLIC_KEY/,
    );
  });
});
