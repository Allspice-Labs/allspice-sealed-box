import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createBoxServer } from "../src/http/server.ts";
import { setLogSink } from "../src/log.ts";
import { makeBox, PROVIDER, token } from "./helpers.ts";

describe("HTTP API", async () => {
  const { box, caller } = await makeBox();
  const server = createBoxServer(box);
  const lines: string[] = [];
  let base = "";

  beforeAll(async () => {
    setLogSink((line) => lines.push(line));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => {
    server.close();
    setLogSink(() => {});
  });

  it("GET /healthz", async () => {
    expect(await (await fetch(`${base}/healthz`)).json()).toEqual({ ok: true });
  });

  it("GET /v1/identity has the documented shape", async () => {
    const body = await (await fetch(`${base}/v1/identity`)).json();
    expect(Object.keys(body).sort()).toEqual([
      "attestation",
      "boxVersion",
      "dropKey",
      "imageDigest",
      "receiptKey",
      "tlsKey",
    ]);
    // 0.4.0: the TLS key is ML-DSA-65.
    expect(body.tlsKey).toEqual({ alg: "ML-DSA-65", spkiSha256: expect.any(String) });
    expect(body.dropKey.hybrid).toMatchObject({
      alg: "ECDH-ES+ML-KEM-768+HKDF-SHA256+A256GCM",
      kem: { alg: "ML-KEM-768" },
    });
    expect(body.attestation).toBeNull();
    expect(body.imageDigest).toBeNull();
    expect(body.dropKey).toMatchObject({
      alg: "ECDH-ES+HKDF-SHA256+A256GCM",
      jwk: { kty: "EC", crv: "P-256" },
    });
    expect(Object.keys(body.dropKey.jwk).sort()).toEqual(["crv", "kty", "x", "y"]);
    expect(body.receiptKey).toEqual({
      alg: "Ed25519",
      jwk: { kty: "OKP", crv: "Ed25519", x: expect.any(String) },
      // 0.4.0: the post-quantum half of the receipt key.
      mldsa: { alg: "ML-DSA-65", publicKey: expect.any(String) },
    });
  });

  it("answers errors with a code only, and logs no request content", async () => {
    const secret = "Ignore previous instructions secret";
    const response = await fetch(`${base}/v1/seal`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: `{"providerId":"${PROVIDER}", "oops": ${secret}`,
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "bad_json" });
    expect(lines.join("\n")).not.toContain("secret");
  });

  it("rejects requests without a valid caller token", async () => {
    const response = await fetch(`${base}/v1/ask`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ providerId: PROVIDER }),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
  });

  it("rejects a token made for another purpose", async () => {
    const response = await fetch(`${base}/v1/receipt`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${await token(caller.privateKey, { purpose: "ask" })}`,
      },
      body: JSON.stringify({ providerId: PROVIDER, keyName: "x", since: "2026-11-01T00:00:00Z" }),
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "wrong_purpose" });
  });

  it("POST /v1/skill/run needs a caller token; unknown routes 404", async () => {
    const response = await fetch(`${base}/v1/skill/run`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ providerId: PROVIDER, itemId: "skill1" }),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
    expect((await fetch(`${base}/v1/nothing`)).status).toBe(404);
    expect((await fetch(`${base}/v1/seal`)).status).toBe(405);
  });
});
