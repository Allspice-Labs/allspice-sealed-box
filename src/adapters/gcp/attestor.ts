/**
 * Attestation from Confidential Space.
 *
 * `token(audience, nonces)` asks the launcher (over a Unix socket inside the VM, not the network)
 * for a fresh token from Google's attestation service, carrying our own audience and nonces.
 * The box puts the SHA-256 of its drop and receipt public keys in the nonces, so the token says
 * "these keys were made inside this image". Socket path and request shape from
 * https://docs.cloud.google.com/confidential-computing/confidential-space/docs/connect-external-resources
 * (POST http://localhost/v1/token on /run/container_launcher/teeserver.sock; up to six nonces,
 * each 10 to 74 bytes; audience at most 512 bytes and not https://sts.googleapis.com).
 *
 * `imageDigest()` reads the digest Google attested (claim `submods.container.image_digest`)
 * from the default token the launcher writes. The box reads its own token here; it does not
 * need to check the signature because the file is written by the launcher, which the image
 * cannot influence. Anyone checking the box verifies the signed token from /v1/identity instead.
 */
import { request } from "node:http";
import type { Attestor } from "../../ports.ts";
import { readAttestationToken } from "./tokens.ts";

export const TEESERVER_SOCKET = "/run/container_launcher/teeserver.sock";

function postOverSocket(socketPath: string, path: string, body: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath,
        path,
        method: "POST",
        headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
        timeout: 15_000,
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => chunks.push(chunk));
        response.on("end", () => {
          if (response.statusCode !== 200) reject(new Error(`teeserver ${response.statusCode}`));
          else resolve(Buffer.concat(chunks).toString("utf8").trim());
        });
        response.on("error", reject);
      },
    );
    req.on("timeout", () => req.destroy(new Error("teeserver timeout")));
    req.on("error", reject);
    req.end(body);
  });
}

export class GcpAttestor implements Attestor {
  private readonly socketPath: string;
  private readonly readToken: () => Promise<string>;

  constructor(options: { socketPath?: string; readToken?: () => Promise<string> } = {}) {
    this.socketPath = options.socketPath ?? TEESERVER_SOCKET;
    this.readToken = options.readToken ?? (() => readAttestationToken());
  }

  async token(audience: string, nonces: string[]): Promise<string | null> {
    if (nonces.length > 6 || nonces.some((nonce) => nonce.length < 10 || nonce.length > 74))
      throw new Error("bad nonces");
    const token = await postOverSocket(
      this.socketPath,
      "/v1/token",
      JSON.stringify({ audience, token_type: "OIDC", nonces }),
    );
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token))
      throw new Error("bad token");
    return token;
  }

  async imageDigest(): Promise<string | null> {
    const claimsPart = (await this.readToken()).split(".")[1] ?? "";
    const claims = JSON.parse(Buffer.from(claimsPart, "base64url").toString("utf8")) as {
      submods?: { container?: { image_digest?: unknown } };
    };
    const digest = claims.submods?.container?.image_digest;
    return typeof digest === "string" && /^sha256:[a-f0-9]{64}$/.test(digest) ? digest : null;
  }
}
