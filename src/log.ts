/**
 * The box's only logger. Logs leave the box (Confidential Space sends them to Cloud Logging, which
 * Allspice can read), so they must never carry provider content, questions or answers, nor a
 * skill run's task, context, tool inputs, tool outputs or output.
 *
 * Two guards:
 *  - At compile time, `log` takes an event name from a fixed list and an object whose keys come
 *    from a fixed list, so `log(content)` or `log("x", { text })` does not type-check.
 *  - At run time, every value must be a finite number, a boolean or a short id (one "word" of at most 64
 *    characters from [A-Za-z0-9_.:/-], no spaces). Anything else, or any unknown key, is dropped
 *    and counted in `dropped`, so a mistake loses a field rather than leaking text.
 *
 * Errors are logged by their code (see errors.ts), never by message: messages from parsers and
 * libraries can quote the input that caused them.
 */

export const LOG_EVENTS = [
  "boot",
  "listening",
  "request",
  "seal",
  "ask",
  "ask_rewrite",
  "skill_run",
  "skill_rewrite",
  "receipt",
  "identity",
  "cache_evict",
  "error",
  "fatal",
] as const;
export type LogEvent = (typeof LOG_EVENTS)[number];

export const LOG_FIELDS = [
  "requestId",
  "route",
  "status",
  "code",
  "ms",
  "providerId",
  "versionId",
  "spaceId",
  "runId",
  "itemId",
  "step",
  "searchIndex",
  "kind",
  "count",
  "entries",
  "bytes",
  "attempt",
  "pass",
  "reasons",
  "mode",
  "port",
  "boxVersion",
  // 0.4.0: whether caller tokens must carry an ML-DSA-65 signature (CALLER_MLDSA_PUBLIC_KEY set).
  "hybridTokens",
] as const;
export type LogField = (typeof LOG_FIELDS)[number];
export type LogFields = Partial<Record<LogField, number | string | boolean>>;

const ALLOWED_FIELDS: ReadonlySet<string> = new Set(LOG_FIELDS);
const ALLOWED_EVENTS: ReadonlySet<string> = new Set(LOG_EVENTS);
const SHORT_ID = /^[A-Za-z0-9_.:/-]{1,64}$/;

export type LogSink = (line: string) => void;

let sink: LogSink = (line) => process.stdout.write(`${line}\n`);

/** Tests swap the sink to inspect lines. */
export function setLogSink(next: LogSink): void {
  sink = next;
}

/** Returns the object that would be written, after the allowlist; exported for tests. */
export function sanitize(event: string, fields: object = {}): Record<string, unknown> {
  const out: Record<string, unknown> = {
    time: new Date().toISOString(),
    event: ALLOWED_EVENTS.has(event) ? event : "invalid_event",
  };
  let dropped = 0;
  for (const [key, value] of Object.entries(fields)) {
    const ok =
      ALLOWED_FIELDS.has(key) &&
      ((typeof value === "number" && Number.isFinite(value)) ||
        typeof value === "boolean" ||
        (typeof value === "string" && SHORT_ID.test(value)));
    if (ok) out[key] = value;
    else dropped += 1;
  }
  if (dropped) out.dropped = dropped;
  return out;
}

export function log(event: LogEvent, fields: LogFields = {}): void {
  try {
    sink(JSON.stringify(sanitize(event, fields)));
  } catch {
    // Logging must never take the box down or surface anything about the failure.
  }
}
