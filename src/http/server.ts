/**
 * The box's HTTP API. JSON in, JSON out, internal network only (the firewall admits Allspice's
 * API alone; see docs/DEPLOY.md). Caller tokens come in the `authorization: Bearer` header.
 *
 * Every response body is either a route's result or `{ error: <code> }`. Errors never carry a
 * message, and nothing from a request body is ever logged.
 */
import { randomUUID } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type RequestListener,
  type Server,
  type ServerResponse,
} from "node:http";
import { createServer as createTlsServer, type Server as TlsServer } from "node:https";
import type { Box } from "../box/box.ts";
import { BoxError, errorCode } from "../errors.ts";
import { log } from "../log.ts";

const MB = 1024 * 1024;
/**
 * Body size caps per route. Guidance, skills and receipts are small. A delta seal carries a
 * library's base copy and the delta envelope together. An ask that carries a library's sealed
 * copy (up to about 35 MB) gets the large cap; an ask by reference (`sealedRef`) gets 1 MB. The
 * server cannot tell which before it has parsed the body, so the large cap bounds the read and
 * the small one is applied after parsing. A skill run carries its state (up to 4 MB) and tool
 * results either way, so its cap stays 8 MB.
 */
const MAX_BODY_BYTES = 1 * MB;
const MAX_ASK_WITH_SEALED_BYTES = 48 * MB;
const MAX_SEAL_BYTES = 96 * MB;
const MAX_SKILL_RUN_BYTES = 8 * MB;

/** A body over `small` must carry a full `sealed` copy; any body is at most `large`. */
async function readJsonCarryingSealed(
  request: IncomingMessage,
  large: number,
  small: number,
): Promise<unknown> {
  const { value, bytes } = await readJsonSized(request, large);
  const carriesSealed = typeof value === "object" && value !== null && "sealed" in value;
  if (bytes > small && !carriesSealed) throw new BoxError("body_too_large");
  return value;
}

async function readJson(request: IncomingMessage, maxBytes = MAX_BODY_BYTES): Promise<unknown> {
  return (await readJsonSized(request, maxBytes)).value;
}

async function readJsonSized(
  request: IncomingMessage,
  maxBytes: number,
): Promise<{ value: unknown; bytes: number }> {
  if (!/^application\/json\b/i.test(request.headers["content-type"] ?? ""))
    throw new BoxError("bad_json");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > maxBytes) throw new BoxError("body_too_large");
    chunks.push(chunk);
  }
  try {
    return { value: JSON.parse(Buffer.concat(chunks).toString("utf8")), bytes: size };
  } catch {
    // JSON.parse's message quotes the input; keep only the code.
    throw new BoxError("bad_json");
  }
}

function bearer(request: IncomingMessage): string | undefined {
  // 0.4.0: a hybrid token's ML-DSA-65 part makes it about 6.5 KB.
  const match = /^Bearer ([A-Za-z0-9_.-]{1,8192})$/.exec(request.headers.authorization ?? "");
  return match?.[1];
}

function send(response: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(text),
    "cache-control": "no-store",
  });
  response.end(text);
}

type Route = (request: IncomingMessage) => Promise<unknown>;

export function routes(box: Box): Record<string, Route> {
  return {
    "GET /healthz": async () => ({ ok: true }),
    "GET /v1/identity": async () => box.identity(),
    "POST /v1/seal": async (request) =>
      box.seal(bearer(request), await readJson(request, MAX_SEAL_BYTES)),
    "POST /v1/ask": async (request) =>
      box.ask(
        bearer(request),
        await readJsonCarryingSealed(request, MAX_ASK_WITH_SEALED_BYTES, MAX_BODY_BYTES),
      ),
    "POST /v1/receipt": async (request) => box.receipt(bearer(request), await readJson(request)),
    "POST /v1/skill/run": async (request) =>
      box.skillRun(bearer(request), await readJson(request, MAX_SKILL_RUN_BYTES)),
  };
}

/** The request handler both listeners share. */
export function boxRequestListener(box: Box): RequestListener {
  const table = routes(box);
  const knownPaths = new Set(Object.keys(table).map((key) => key.split(" ")[1]));
  return async (request, response) => {
    const started = performance.now();
    const requestId = randomUUID();
    const path = (request.url ?? "/").split("?")[0] ?? "/";
    const route = table[`${request.method} ${path}`];
    let status = 200;
    let code: string | undefined;
    try {
      if (!route) throw new BoxError(knownPaths.has(path) ? "method_not_allowed" : "not_found");
      send(response, 200, await route(request));
    } catch (error) {
      code = errorCode(error);
      status = error instanceof BoxError ? error.status : 500;
      if (!response.headersSent) send(response, status, { error: code });
      else response.destroy();
    } finally {
      log("request", {
        requestId,
        route: route ? path : "unknown",
        status,
        ms: Math.round(performance.now() - started),
        ...(code ? { code } : {}),
      });
    }
  };
}

function limitTimes<T extends Server | TlsServer>(server: T): T {
  server.requestTimeout = 120_000;
  server.headersTimeout = 10_000;
  return server;
}

/** The plain HTTP listener (port 8080), kept through the move to TLS. */
export function createBoxServer(box: Box): Server {
  return limitTimes(createServer(boxRequestListener(box)));
}

/**
 * 0.3.0: the TLS listener (port 8443). TLS 1.3 only, and the hybrid post-quantum key exchange
 * X25519MLKEM768 is the only group it accepts, so a client that offers only classical groups, or
 * an older TLS version, gets no connection. Its key and certificate are the box's TLS identity
 * (src/crypto/tls-cert.ts), which `/v1/identity` lists and the attestation binds.
 */
export function createBoxTlsServer(box: Box): TlsServer {
  return limitTimes(
    createTlsServer(
      {
        key: box.keys.tls.keyPem,
        cert: box.keys.tls.certPem,
        minVersion: "TLSv1.3",
        ecdhCurve: "X25519MLKEM768",
      },
      boxRequestListener(box),
    ),
  );
}
