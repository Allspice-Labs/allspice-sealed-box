// 0.3.0: the hybrid post-quantum drop key and the TLS listener.
import { createHash, X509Certificate } from "node:crypto";
import type { AddressInfo } from "node:net";
import tls from "node:tls";
import { afterEach, describe, expect, it } from "vitest";
import { encryptForBox } from "../src/client/encrypt-for-box.ts";
import { hashNonce, rawKeyNonce, verifyIdentity } from "../src/client/verify.ts";
import { gcpConfigFromEnv } from "../src/config.ts";
import { generateBoxKeys, openEnvelope } from "../src/crypto/box-keys.ts";
import { makeTlsIdentity } from "../src/crypto/tls-cert.ts";
import { createBoxTlsServer } from "../src/http/server.ts";
import { fakeAttestation, GUIDANCE, makeBox, PROVIDER } from "./helpers.ts";

describe("hybrid drop envelope (version 2)", () => {
  it("round-trips with the hybrid key, and version 1 still opens", async () => {
    const keys = await generateBoxKeys();
    const v2 = await encryptForBox(keys.drop.jwk, PROVIDER, "guidance", GUIDANCE, keys.kem.hybrid);
    expect(v2.v).toBe(2);
    expect(v2.kid).toBe(keys.kem.hybrid.kid);
    expect(JSON.stringify(v2)).not.toContain("caching plugin");
    expect(await openEnvelope(keys, v2, PROVIDER, "guidance")).toEqual(GUIDANCE);
    const v1 = await encryptForBox(keys.drop.jwk, PROVIDER, "guidance", GUIDANCE);
    expect(v1.v).toBe(1);
    expect(await openEnvelope(keys, v1, PROVIDER, "guidance")).toEqual(GUIDANCE);
  });

  it("refuses a tampered ML-KEM ciphertext, a swapped ephemeral key and another provider", async () => {
    const keys = await generateBoxKeys();
    const v2 = await encryptForBox(keys.drop.jwk, PROVIDER, "guidance", GUIDANCE, keys.kem.hybrid);
    if (v2.v !== 2) throw new Error("expected version 2");
    const flip = (text: string, at: number) =>
      text.slice(0, at) + (text[at] === "A" ? "B" : "A") + text.slice(at + 1);
    await expect(
      openEnvelope(keys, { ...v2, kem: flip(v2.kem, 100) }, PROVIDER, "guidance"),
    ).rejects.toMatchObject({ code: "cannot_open" });
    const other = await encryptForBox(
      keys.drop.jwk,
      PROVIDER,
      "guidance",
      GUIDANCE,
      keys.kem.hybrid,
    );
    await expect(
      openEnvelope(keys, { ...v2, epk: other.epk }, PROVIDER, "guidance"),
    ).rejects.toMatchObject({ code: "cannot_open" });
    await expect(openEnvelope(keys, v2, "someone-else", "guidance")).rejects.toMatchObject({
      code: "cannot_open",
    });
    await expect(
      openEnvelope(keys, { ...v2, kem: v2.kem.slice(1) }, PROVIDER, "guidance"),
    ).rejects.toMatchObject({ code: "bad_request" });
  });

  it("says so when a version 2 envelope was made for a different box", async () => {
    const oldBox = await generateBoxKeys();
    const newBox = await generateBoxKeys();
    const v2 = await encryptForBox(
      oldBox.drop.jwk,
      PROVIDER,
      "guidance",
      GUIDANCE,
      oldBox.kem.hybrid,
    );
    await expect(openEnvelope(newBox, v2, PROVIDER, "guidance")).rejects.toMatchObject({
      code: "drop_key_changed",
    });
  });

  it("falls back to version 1 where WebCrypto has no ML-KEM, without failing", async () => {
    const keys = await generateBoxKeys();
    const subtle = crypto.subtle as unknown as Record<string, unknown>;
    const proto = Object.getPrototypeOf(subtle) as Record<string, unknown>;
    const original = proto.encapsulateBits;
    Object.defineProperty(proto, "encapsulateBits", { value: undefined, configurable: true });
    try {
      const envelope = await encryptForBox(
        keys.drop.jwk,
        PROVIDER,
        "guidance",
        GUIDANCE,
        keys.kem.hybrid,
      );
      expect(envelope.v).toBe(1);
      expect(await openEnvelope(keys, envelope, PROVIDER, "guidance")).toEqual(GUIDANCE);
    } finally {
      Object.defineProperty(proto, "encapsulateBits", { value: original, configurable: true });
    }
    // A hybrid key the runtime can't import is a fallback too, not a failure.
    const broken = { ...keys.kem.hybrid, kem: { ...keys.kem.hybrid.kem, publicKey: "AAAA" } };
    expect((await encryptForBox(keys.drop.jwk, PROVIDER, "guidance", GUIDANCE, broken)).v).toBe(1);
  });
});

describe("identity binds the new keys", () => {
  it("lists the hybrid and TLS keys, and the attestation binds both", async () => {
    const { attestor, jwks, digest } = await fakeAttestation();
    const { box } = await makeBox({ attestor });
    const identity = await box.identity();
    expect(identity.dropKey.hybrid.kem.alg).toBe("ML-KEM-768");
    expect(identity.tlsKey.spkiSha256).toBe(box.keys.tls.spkiSha256);
    expect(box.keys.nonces).toHaveLength(5);
    expect(box.keys.nonces).toContain(await rawKeyNonce(identity.dropKey.hybrid.kem.publicKey));
    expect(box.keys.nonces).toContain(hashNonce(identity.tlsKey.spkiSha256));
    for (const nonce of box.keys.nonces) expect(nonce.length).toBeLessThanOrEqual(74);
    expect(await verifyIdentity(identity, digest, jwks)).toEqual({ ok: true, imageDigest: digest });
    const other = await makeBox();
    expect(
      await verifyIdentity(
        { ...identity, tlsKey: { spkiSha256: other.box.keys.tls.spkiSha256 } },
        digest,
        jwks,
      ),
    ).toMatchObject({ ok: false, reason: "TLS key not bound to the attestation" });
    expect(
      await verifyIdentity(
        { ...identity, dropKey: { ...identity.dropKey, hybrid: other.box.keys.kem.hybrid } },
        digest,
        jwks,
      ),
    ).toMatchObject({ ok: false, reason: "ML-KEM drop key not bound to the attestation" });
  });
});

describe("TLS listener", () => {
  const servers: { close(): void }[] = [];
  afterEach(() => {
    for (const server of servers.splice(0)) server.close();
  });

  it("makes a certificate that parses and carries the listed key", () => {
    const id = makeTlsIdentity();
    const cert = new X509Certificate(id.certPem);
    expect(cert.subject).toContain("allspice-sealed-box");
    // 0.4.0: ML-DSA-65.
    expect(cert.publicKey.asymmetricKeyType).toBe("ml-dsa-65");
    // The signature algorithm is OID 2.16.840.1.101.3.4.3.18, inside the certificate and after it.
    const oid = Buffer.from("300b0609608648016503040312", "hex");
    expect(cert.raw.indexOf(oid)).toBeGreaterThan(0);
    expect(cert.raw.lastIndexOf(oid)).toBeGreaterThan(cert.raw.indexOf(oid));
    expect(cert.verify(cert.publicKey)).toBe(true);
    const spki = cert.publicKey.export({ type: "spki", format: "der" });
    expect(createHash("sha256").update(spki).digest("base64url")).toBe(id.spkiSha256);
    expect(hashNonce(id.spkiSha256)).toBe(id.nonce);
  });

  async function listen() {
    const { box } = await makeBox();
    const server = createBoxTlsServer(box);
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    return { box, port: (server.address() as AddressInfo).port };
  }

  function handshake(port: number, options: tls.ConnectionOptions) {
    return new Promise<tls.TLSSocket>((resolve, reject) => {
      const socket = tls.connect({
        host: "127.0.0.1",
        port,
        rejectUnauthorized: false,
        ...options,
      });
      socket.once("secureConnect", () => resolve(socket));
      socket.once("error", reject);
    });
  }

  it("accepts only TLS 1.3 with X25519MLKEM768 and presents the listed key", async () => {
    const { box, port } = await listen();
    const socket = await handshake(port, { ecdhCurve: "X25519MLKEM768" });
    expect(socket.getProtocol()).toBe("TLSv1.3");
    const peer = socket.getPeerX509Certificate();
    expect(peer?.publicKey.asymmetricKeyType).toBe("ml-dsa-65");
    const spki = peer?.publicKey.export({ type: "spki", format: "der" });
    expect(
      createHash("sha256")
        .update(spki as Buffer)
        .digest("base64url"),
    ).toBe(box.keys.tls.spkiSha256);
    socket.destroy();
    await expect(handshake(port, { ecdhCurve: "X25519:P-256" })).rejects.toThrow();
    await expect(handshake(port, { maxVersion: "TLSv1.2" })).rejects.toThrow();
  });

  it("serves the API over TLS", async () => {
    const { box, port } = await listen();
    const body = await new Promise<string>((resolve, reject) => {
      const socket = tls.connect(
        { host: "127.0.0.1", port, rejectUnauthorized: false, ecdhCurve: "X25519MLKEM768" },
        () => socket.end("GET /v1/identity HTTP/1.1\r\nHost: box\r\nConnection: close\r\n\r\n"),
      );
      let text = "";
      socket.on("data", (chunk) => {
        text += chunk;
      });
      socket.on("end", () => resolve(text));
      socket.on("error", reject);
    });
    expect(body).toContain(box.keys.tls.spkiSha256);
  });
});

describe("PLAIN_LISTENER", () => {
  const base = {
    CALLER_PUBLIC_KEY: "A".repeat(43),
    WIP_PROVIDER_AUDIENCE:
      "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool1/providers/prov1",
    VERTEX_PROJECT: "alli-sealed",
  };
  it("is on by default, off when set off, and refuses anything else", () => {
    expect(gcpConfigFromEnv(base).plainListener).toBe(true);
    expect(gcpConfigFromEnv({ ...base, PLAIN_LISTENER: "off" }).plainListener).toBe(false);
    expect(() => gcpConfigFromEnv({ ...base, PLAIN_LISTENER: "maybe" })).toThrow(/PLAIN_LISTENER/);
  });
});
