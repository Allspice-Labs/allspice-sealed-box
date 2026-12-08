/**
 * Shared start-up for both entry points: guards against crash output, builds the box, listens.
 *
 * Node's default crash handler prints the error message and stack to stderr, and stderr goes to
 * Cloud Logging. Messages can quote content (a JSON parse error does), so the box replaces the
 * handlers: it logs the error code only, then exits.
 */
import type { Server } from "node:http";
import { Box, type BoxOptions } from "./box/box.ts";
import { errorCode } from "./errors.ts";
import { createBoxServer } from "./http/server.ts";
import { log } from "./log.ts";
import { BOX_VERSION } from "./version.ts";

export const PORT = 8080;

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
): Promise<Server> {
  const box = await Box.create({ ...options, boxVersion: BOX_VERSION });
  log("boot", { mode, boxVersion: BOX_VERSION });
  setInterval(() => {
    const dropped = box.cache.sweep();
    if (dropped) log("cache_evict", { count: dropped });
  }, 30_000).unref();
  const server = createBoxServer(box);
  await new Promise<void>((resolve) => server.listen(PORT, resolve));
  log("listening", { port: PORT });
  return server;
}
