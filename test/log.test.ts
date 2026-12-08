import { afterEach, describe, expect, it } from "vitest";
import { log, sanitize, setLogSink } from "../src/log.ts";

describe("logger", () => {
  afterEach(() => setLogSink(() => {}));

  it("keeps allowlisted fields with numbers and short ids", () => {
    const out = sanitize("ask", { providerId: "acme-hosting", ms: 12, entries: 3, pass: true });
    expect(out).toMatchObject({
      event: "ask",
      providerId: "acme-hosting",
      ms: 12,
      entries: 3,
      pass: true,
    });
    expect(out).not.toHaveProperty("dropped");
  });

  it("drops fields that are not on the allowlist", () => {
    const out = sanitize("ask", { text: "secret guidance", question: "q" });
    expect(out).not.toHaveProperty("text");
    expect(out).not.toHaveProperty("question");
    expect(out.dropped).toBe(2);
  });

  it("drops allowlisted fields whose values could carry text", () => {
    const out = sanitize("ask", {
      code: "Run only one caching plugin at a time",
      providerId: "x".repeat(65),
      count: Number.NaN,
      route: { nested: "object" },
    });
    expect(Object.keys(out).sort()).toEqual(["dropped", "event", "time"]);
    expect(out.dropped).toBe(4);
  });

  it("replaces unknown event names", () => {
    expect(sanitize("Run only one caching plugin").event).toBe("invalid_event");
  });

  it("does not compile when given content", () => {
    const lines: string[] = [];
    setLogSink((line) => lines.push(line));
    const content = "secret guidance text";
    // @ts-expect-error: event must be one of LOG_EVENTS
    log(content);
    // @ts-expect-error: `text` is not an allowed field
    log("ask", { text: content });
    expect(lines.join("\n")).not.toContain("secret");
  });
});
