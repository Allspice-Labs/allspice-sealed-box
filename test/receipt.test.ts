import { describe, expect, it } from "vitest";
import { toBase64Url } from "../src/client/encrypt-for-box.ts";
import { publicKeyNonce, verifyIdentity, verifyReceipt } from "../src/client/verify.ts";
import type { Attestor } from "../src/ports.ts";
import { KEY, makeBox, PROVIDER, sealThrough, token } from "./helpers.ts";

const CHANGE = {
  time: "2026-12-01T10:00:00Z",
  method: "SetIamPolicy",
  principal: "someone@allspice.example",
  resource: KEY,
};

async function receiptFrom(options: Parameters<typeof makeBox>[0] = {}) {
  const made = await makeBox(options);
  const { box, caller } = made;
  const { sealed } = await sealThrough(box, caller);
  await box.ask(await token(caller.privateKey, { purpose: "ask" }), {
    providerId: PROVIDER,
    providerName: "Acme Hosting",
    versionId: "v1",
    sealed,
    question: "How big should photo uploads be?",
  });
  const receipt = await box.receipt(await token(caller.privateKey, { purpose: "receipt" }), {
    providerId: PROVIDER,
    keyName: KEY,
    since: "2026-11-01T00:00:00Z",
  });
  return { ...made, receipt };
}

describe("receipts", () => {
  it("are signed by the receipt key and verify", async () => {
    const { box, receipt } = await receiptFrom({ changes: [CHANGE] });
    expect(receipt.payload).toMatchObject({
      providerId: PROVIDER,
      keyName: KEY,
      boxVersion: "test",
      imageDigest: null,
      keyRuleChanges: [CHANGE],
    });
    expect(Object.values(receipt.payload.usesByDay)).toEqual([1]);
    expect(await verifyReceipt(receipt.payload, receipt.signature, box.keys.receipt.jwk)).toBe(
      true,
    );
  });

  it("detect tampering", async () => {
    const { box, receipt } = await receiptFrom({ changes: [CHANGE] });
    const jwk = box.keys.receipt.jwk;
    expect(
      await verifyReceipt({ ...receipt.payload, keyRuleChanges: [] }, receipt.signature, jwk),
    ).toBe(false);
    expect(await verifyReceipt({ ...receipt.payload, usesByDay: {} }, receipt.signature, jwk)).toBe(
      false,
    );
    const other = await makeBox();
    expect(
      await verifyReceipt(receipt.payload, receipt.signature, other.box.keys.receipt.jwk),
    ).toBe(false);
  });

  it('say "couldNotCheck" when the audit log cannot be read', async () => {
    const { receipt } = await receiptFrom({ changes: "fail" });
    expect(receipt.payload.keyRuleChanges).toBe("couldNotCheck");
  });

  it("refuse another provider's key", async () => {
    const { box, caller } = await makeBox();
    await expect(
      box.receipt(await token(caller.privateKey, { purpose: "receipt" }), {
        providerId: PROVIDER,
        keyName: KEY.replace(PROVIDER, "other"),
        since: "2026-11-01T00:00:00Z",
      }),
    ).rejects.toMatchObject({ code: "wrong_key" });
  });
});

/** A stand-in for Google's attestation service: an RS256 JWT with Confidential Space claims. */
async function fakeAttestation() {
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

describe("identity binding", () => {
  it("ties the receipt key to the attested image through the nonces", async () => {
    const { attestor, jwks, digest } = await fakeAttestation();
    const { box } = await makeBox({ attestor });
    const identity = await box.identity();
    expect(identity.imageDigest).toBe(digest);
    expect(await verifyIdentity(identity, digest, jwks)).toEqual({ ok: true, imageDigest: digest });
    expect(await verifyIdentity(identity, `sha256:${"b".repeat(64)}`, jwks)).toMatchObject({
      ok: false,
    });
    const other = await makeBox();
    const swapped = {
      ...identity,
      receiptKey: other.box.keys.receipt.jwk
        ? { jwk: other.box.keys.receipt.jwk }
        : identity.receiptKey,
    };
    expect(await verifyIdentity(swapped, digest, jwks)).toMatchObject({
      ok: false,
      reason: "receipt key not bound to the attestation",
    });
    expect(box.keys.nonces).toContain(await publicKeyNonce(box.keys.receipt.jwk));
  });
});
