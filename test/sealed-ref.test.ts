/** Sending a sealed copy by reference (`sealedRef`) on /v1/ask and /v1/skill/run. */
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import type { RespondWithTools } from "../src/adapters/local/model.ts";
import { CACHE_TTL_MS } from "../src/box/cache.ts";
import { sealedDigest, sealedRef } from "../src/client/sealed-ref.ts";
import { checkContent } from "../src/content/check.ts";
import { parseContent } from "../src/content/shapes.ts";
import type { SealedCopy } from "../src/crypto/sealed.ts";
import { createBoxServer } from "../src/http/server.ts";
import { LIBRARY, makeBox, PROVIDER, SKILL, sealLibrary, sealThrough, token } from "./helpers.ts";

type Made = Awaited<ReturnType<typeof makeBox>>;
const ITEM = "lib-np";
const today = () => new Date().toISOString().slice(0, 10);

async function ask(made: Made, source: object, claims: object = {}, now = Date.now()) {
  return made.box.ask(
    await token(made.caller.privateKey, { purpose: "ask", spaceId: "s1", ...claims }, now),
    {
      providerId: PROVIDER,
      providerName: "Acme Hosting",
      kind: "library",
      itemId: ITEM,
      versionId: "lib1",
      question: "How do I fill in the structured data markup?",
      ...source,
    },
  );
}

async function sealedLibrary(made: Made) {
  const { sealed } = await sealLibrary(made.box, made.caller, LIBRARY);
  if (!sealed) throw new Error("not sealed");
  return sealed;
}

describe("asks by reference", () => {
  it("the client's digest matches the box's cache key: a ref hits after a full ask", async () => {
    const made = await makeBox();
    const sealed = await sealedLibrary(made);
    expect(await ask(made, { sealed })).toMatchObject({ usedEntryIds: ["structured-data"] });
    const ref = await sealedRef("lib1", sealed);
    expect(ref.digest).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await ask(made, { sealedRef: ref })).toMatchObject({
      usedEntryIds: ["structured-data"],
      screened: true,
    });
    // Both calls counted, the same way.
    expect(made.box.counters.usesByItem(PROVIDER, new Date(0), new Date())).toEqual({
      [ITEM]: { [today()]: 2 },
    });
  });

  it("a miss answers needSealed without counting; the retry with sealed counts once", async () => {
    const made = await makeBox({ limits: { asksPerSpacePerDay: 1 } });
    const sealed = await sealedLibrary(made);
    const ref = await sealedRef("lib1", sealed);
    expect(await ask(made, { sealedRef: ref })).toEqual({ needSealed: true });
    expect(made.box.counters.usesByDay(PROVIDER, new Date(0), new Date())).toEqual({});
    expect(await ask(made, { sealed })).toHaveProperty("answer");
    expect(made.box.counters.usesByDay(PROVIDER, new Date(0), new Date())).toEqual({
      [today()]: 1,
    });
    // The ceiling applies to refs exactly as to full copies.
    expect(await ask(made, { sealedRef: ref })).toEqual({ refused: "ceiling" });
  });

  it("a ref cannot reach another provider's or another version's open content", async () => {
    const made = await makeBox();
    const sealed = await sealedLibrary(made);
    await ask(made, { sealed });
    const ref = await sealedRef("lib1", sealed);
    const other = await made.box.ask(
      await token(made.caller.privateKey, { purpose: "ask", providerId: "other-co" }),
      {
        providerId: "other-co",
        providerName: "Other",
        kind: "library",
        itemId: ITEM,
        versionId: "lib1",
        question: "structured data markup?",
        sealedRef: ref,
      },
    );
    expect(other).toEqual({ needSealed: true });
    expect(
      await ask(made, { versionId: "lib2", sealedRef: { versionId: "lib2", digest: ref.digest } }),
    ).toEqual({ needSealed: true });
    // Nor guidance content through a library ask, or the other way round.
    expect(await ask(made, { kind: "guidance", sealedRef: ref })).toEqual({ needSealed: true });
  });

  it("checks the caller token before anything else, and refuses malformed refs", async () => {
    const made = await makeBox();
    const sealed = await sealedLibrary(made);
    await ask(made, { sealed });
    const ref = await sealedRef("lib1", sealed);
    await expect(ask(made, { sealedRef: ref }, { purpose: "seal" })).rejects.toMatchObject({
      code: "wrong_purpose",
    });
    await expect(ask(made, { sealedRef: ref }, { itemId: "other" })).rejects.toMatchObject({
      code: "wrong_item",
    });
    for (const bad of [
      { sealed, sealedRef: ref },
      { sealedRef: { ...ref, versionId: "lib2" } },
      { sealedRef: { ...ref, digest: "short" } },
      { sealedRef: { ...ref, extra: 1 } },
    ])
      await expect(ask(made, bad)).rejects.toMatchObject({ code: "bad_request" });
  });

  it("answers needSealed once the opened copy has expired from the cache", async () => {
    let now = Date.now();
    const made = await makeBox({ now: () => now });
    const sealed = await sealedLibrary(made);
    await ask(made, { sealed }, {}, now);
    const ref = await sealedRef("lib1", sealed);
    now += CACHE_TTL_MS - 1000;
    expect(await ask(made, { sealedRef: ref }, {}, now)).toHaveProperty("answer");
    now += 2000;
    expect(await ask(made, { sealedRef: ref }, {}, now)).toEqual({ needSealed: true });
  });

  it("guidance (0.1 content) can be asked by reference too", async () => {
    const made = await makeBox();
    const { sealed } = await sealThrough(made.box, made.caller);
    const base = {
      providerId: PROVIDER,
      providerName: "Acme Hosting",
      versionId: "v1",
      question: "How big should my photo uploads be?",
    };
    const t = await token(made.caller.privateKey, { purpose: "ask" });
    await made.box.ask(t, { ...base, sealed });
    expect(
      await made.box.ask(t, { ...base, sealedRef: await sealedRef("v1", sealed as SealedCopy) }),
    ).toMatchObject({ usedEntryIds: ["image-sizes"] });
  });
});

describe("skill runs by reference", () => {
  const steps: RespondWithTools = (_s, _t, _tools, call) =>
    call < 3 ? { calls: [{ name: "list_plugins", input: {} }] } : "Nothing needs fixing.";
  const TOOLS = [{ name: "list_plugins", description: "Lists plugins.", inputSchema: {} }];

  async function run(made: Made, source: object, extra: object = {}) {
    return made.box.skillRun(
      await token(made.caller.privateKey, { purpose: "skill_run", itemId: "sk", spaceId: "s1" }),
      {
        providerId: PROVIDER,
        itemId: "sk",
        versionId: "sk1",
        providerName: "Acme Hosting",
        task: "Audit my plugins.",
        tools: TOOLS,
        ...source,
        ...extra,
      },
    );
  }
  const results = (id: string) => [{ id, output: "none", isError: false }];

  it("later steps by ref keep the state bound to the same sealed copy", async () => {
    const made = await makeBox({ tools: steps, limits: { skillRunsPerSpacePerDay: 2 } });
    const { sealed } = await sealThrough(made.box, made.caller, SKILL, "skill", "sk1");
    const ref = await sealedRef("sk1", sealed as SealedCopy);

    // First step by ref: not open yet, so needSealed, and nothing counted.
    expect(await run(made, { sealedRef: ref })).toEqual({ needSealed: true });
    const first = await run(made, { sealed });
    if (!("state" in first)) throw new Error("no state");
    const second = await run(
      made,
      { sealedRef: ref },
      { state: first.state, toolResults: results("c1_0") },
    );
    if (!("state" in second)) throw new Error("no state");
    expect(
      await run(made, { sealedRef: ref }, { state: second.state, toolResults: results("c2_0") }),
    ).toEqual({ status: "done", output: "Nothing needs fixing.", screened: true });
    // Three steps, one run counted.
    expect(made.box.counters.usesByItem(PROVIDER, new Date(0), new Date())).toEqual({
      sk: { [today()]: 1 },
    });

    // A state is not accepted with a reference to another sealed copy, even one that is open.
    const other = await sealThrough(made.box, made.caller, SKILL, "skill", "sk1");
    expect(await run(made, { sealed: other.sealed })).toHaveProperty("status");
    const otherRef = await sealedRef("sk1", other.sealed as SealedCopy);
    expect(
      await run(
        made,
        { sealedRef: otherRef },
        { state: second.state, toolResults: results("c2_0") },
      ),
    ).toEqual({ refused: "expired" });
    // Two runs counted: the space ceiling of two is reached, by ref as by full copy.
    expect(await run(made, { sealedRef: ref })).toEqual({ refused: "ceiling" });
  });
});

describe("body limits and the content check", () => {
  it("an ask over 1 MB must carry a full sealed copy", async () => {
    const { box } = await makeBox();
    const server = createBoxServer(box);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      const post = (body: object) =>
        fetch(`${base}/v1/ask`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
      const padding = "x".repeat(1_100_000);
      expect((await post({ providerId: PROVIDER, sealedRef: {}, padding })).status).toBe(413);
      // With `sealed`, the large cap applies (this one then fails on its missing token).
      expect((await post({ providerId: PROVIDER, sealed: {}, padding })).status).toBe(401);
    } finally {
      server.close();
    }
  });

  it("the client digest is SHA-256 over wrappedDek, NUL, ciphertext", async () => {
    const digest = await sealedDigest({ wrappedDek: "a", ciphertext: "b" });
    const { createHash } = await import("node:crypto");
    expect(digest).toBe(createHash("sha256").update("a\0b").digest("base64url"));
  });

  it("checks long text with no spaces in linear time, and still finds emails", () => {
    const skill = (body: string) =>
      checkContent(parseContent("skill", { name: "n", description: "d", body }));
    const started = performance.now();
    expect(skill("b".repeat(40_000)).pass).toBe(true);
    expect(performance.now() - started).toBeLessThan(500);
    expect(skill(`${"a".repeat(39_000)}@example.com`).reasons).toContain("email_address");
  });
});
