/** 0.1 callers keep working unchanged against a 0.2 box. */
import { describe, expect, it } from "vitest";
import { encryptForBox } from "../src/client/encrypt-for-box.ts";
import { checkContent } from "../src/content/check.ts";
import { parseContent } from "../src/content/shapes.ts";
import { openEnvelope } from "../src/crypto/box-keys.ts";
import {
  GUIDANCE,
  KEY,
  LIBRARY,
  makeBox,
  PROVIDER,
  sealLibrary,
  sealThrough,
  token,
} from "./helpers.ts";

const ask01 = (sealed: unknown) => ({
  providerId: PROVIDER,
  providerName: "Acme Hosting",
  versionId: "v1",
  sealed,
  question: "How big should my photo uploads be?",
});

describe("0.1 compatibility", () => {
  it("a 0.1 guidance seal, ask and receipt (no kind on ask, no itemId anywhere)", async () => {
    const { box, caller, model } = await makeBox();
    const result = await sealThrough(box, caller);
    // Guidance facts are what they were: no searchIndex, no embeddings made.
    expect(result.facts).toEqual({
      count: 3,
      entryIds: ["cache-plugins", "plugin-updates", "image-sizes"],
    });
    expect(model.embedCalls).toHaveLength(0);

    const answer = await box.ask(
      await token(caller.privateKey, { purpose: "ask", spaceId: "s1" }),
      ask01(result.sealed),
    );
    expect(Object.keys(answer).sort()).toEqual(["answer", "screened", "usedEntryIds"]);
    expect(answer).toMatchObject({ usedEntryIds: ["image-sizes"], screened: true });
    expect(model.embedCalls).toHaveLength(0);

    const receipt = await box.receipt(await token(caller.privateKey, { purpose: "receipt" }), {
      providerId: PROVIDER,
      keyName: KEY,
      since: "2026-11-01T00:00:00Z",
    });
    expect(Object.values(receipt.payload.usesByDay)).toEqual([1]);
    expect(receipt.payload.usesByItem).toEqual({});
  });

  it('kind "guidance" on an ask is the same as no kind; unknown kinds are refused', async () => {
    const { box, caller } = await makeBox();
    const { sealed } = await sealThrough(box, caller);
    const ask = async (extra: object) =>
      box.ask(await token(caller.privateKey, { purpose: "ask" }), { ...ask01(sealed), ...extra });
    expect(await ask({ kind: "guidance" })).toMatchObject({ usedEntryIds: ["image-sizes"] });
    await expect(ask({ kind: "skill" })).rejects.toMatchObject({ code: "bad_request" });
  });

  it("a guidance ask that names an item is counted per item too", async () => {
    const { box, caller } = await makeBox();
    const { sealed } = await sealThrough(box, caller);
    await box.ask(await token(caller.privateKey, { purpose: "ask", itemId: "g1" }), {
      ...ask01(sealed),
      itemId: "g1",
    });
    const today = new Date().toISOString().slice(0, 10);
    expect(box.counters.usesByItem(PROVIDER, new Date(0), new Date())).toEqual({
      g1: { [today]: 1 },
    });
  });

  it("guidance limits are unchanged; the skill body limit is raised to 40,000", () => {
    const guidance = (text: string) =>
      parseContent("guidance", {
        entries: [{ id: "e", text, appliesWhen: "Always.", updated: "2026-01-01" }],
      });
    expect(checkContent(guidance("x".repeat(500))).pass).toBe(true);
    expect(checkContent(guidance("x".repeat(501))).reasons).toEqual(["too_long"]);
    const skill = (body: string) => parseContent("skill", { name: "n", description: "d", body });
    expect(checkContent(skill("step ".repeat(8_000))).pass).toBe(true);
    expect(checkContent(skill(`${"step ".repeat(8_000)}!`)).reasons).toEqual(["too_long"]);
  });

  it("kinds stay apart: envelopes and sealed copies open only as the kind they were made for", async () => {
    const made = await makeBox();
    const envelope = await encryptForBox(made.box.keys.drop.jwk, PROVIDER, "guidance", GUIDANCE);
    await expect(openEnvelope(made.box.keys, envelope, PROVIDER, "library")).rejects.toMatchObject({
      code: "cannot_open",
    });

    const guidance = await sealThrough(made.box, made.caller);
    await expect(
      made.box.ask(await token(made.caller.privateKey, { purpose: "ask", itemId: "x" }), {
        ...ask01(guidance.sealed),
        kind: "library",
        itemId: "x",
      }),
    ).rejects.toMatchObject({ code: "cannot_open" });

    const library = await sealLibrary(made.box, made.caller, LIBRARY, { versionId: "v1" });
    await expect(
      made.box.ask(await token(made.caller.privateKey, { purpose: "ask" }), ask01(library.sealed)),
    ).rejects.toMatchObject({ code: "cannot_open" });
  });

  it("guidance and skill sealed copies keep the 0.1 size cap", async () => {
    const { box, caller } = await makeBox();
    const { sealed } = await sealThrough(box, caller);
    const huge = { ...sealed, ciphertext: "A".repeat(2_000_001) };
    await expect(
      box.ask(await token(caller.privateKey, { purpose: "ask" }), ask01(huge)),
    ).rejects.toMatchObject({ code: "bad_request" });
  });
});
