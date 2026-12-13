/**
 * Shared start-up for both entry points: guards against crash output, builds the box, listens.
 *
 * Node's default crash handler prints the error message and stack to stderr, and stderr goes to
 * Cloud Logging. Messages can quote content (a JSON parse error does), so the box replaces the
 * handlers: it logs the error code only, then exits.
 */
import type { Server } from "node:http";
import type { Server as TlsServer } from "node:https";
import { Box, type BoxOptions } from "./box/box.ts";
import { errorCode } from "./errors.ts";
import { createBoxServer, createBoxTlsServer } from "./http/server.ts";
import { log } from "./log.ts";
import { BOX_VERSION } from "./version.ts";

export const PORT = 8080;
/** 0.3.0: the TLS listener's port (post-quantum key exchange; see createBoxTlsServer). */
export const TLS_PORT = 8443;

export function installCrashGuards(): void {
  const fatal = (error: unknown) => {
    log("fatal", { code: errorCode(error) });
    process.exit(1);
  };
  process.on("uncaughtException", fatal);
  process.on("unhandledRejection", fatal);
}

export async function runBox(
  options: Omit<BoxOptions, "boxVersion">,
  mode: "gcp" | "local",
  /**
   * Whether the plain listener on PORT runs beside the TLS one. It stays on while Allspice's API
   * moves to the TLS port; PLAIN_LISTENER=off turns it off afterwards (docs/DEPLOY.md).
   */
  plainOn = true,
): Promise<{ plain: Server | null; tls: TlsServer }> {
  const box = await Box.create({ ...options, boxVersion: BOX_VERSION });
  log("boot", {
    mode,
    boxVersion: BOX_VERSION,
    hybridTokens: Boolean(options.callerMldsaPublicKey),
  });
  setInterval(() => {
    const dropped = box.cache.sweep();
    if (dropped) log("cache_evict", { count: dropped });
  }, 30_000).unref();
  const tls = createBoxTlsServer(box);
  await new Promise<void>((resolve) => tls.listen(TLS_PORT, resolve));
  log("listening", { port: TLS_PORT, mode: "tls" });
  let plain: Server | null = null;
  if (plainOn) {
    plain = createBoxServer(box);
    await new Promise<void>((resolve) => plain?.listen(PORT, resolve));
    log("listening", { port: PORT, mode: "plain" });
  }
  return { plain, tls };
}
