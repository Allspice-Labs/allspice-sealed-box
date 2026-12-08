import { describe, expect, it } from "vitest";
import { screenAnswer, screenIndex } from "../src/content/screen.ts";
import { GUIDANCE, makeBox, sealThrough, token } from "./helpers.ts";

const index = screenIndex(GUIDANCE.entries);
const COPIED =
  "Acme Hosting says: run only one caching plugin at a time because two page caches fight over the same files.";
const PARAPHRASE =
  "Acme Hosting recommends keeping a single cache tool active (updated October 2026); having two at once makes them clash and readers may see outdated pages.";

describe("answer screening", () => {
  it("blocks a 12-word copied run", () => {
    expect(screenAnswer(COPIED, index)).toEqual({ pass: false, code: "long_run" });
  });

  it("blocks heavy 5-gram overlap without a 12-word run", () => {
    const patchwork =
      "Run only one caching plugin at a time. Two page caches fight over the same files.";
    expect(screenAnswer(patchwork, index)).toEqual({ pass: false, code: "overlap" });
  });

  it("passes a paraphrase", () => {
    expect(screenAnswer(PARAPHRASE, index)).toEqual({ pass: true });
  });

  it("ignores case and punctuation when comparing", () => {
    expect(screenAnswer(COPIED.toUpperCase().replace(/ /g, " -- "), index).pass).toBe(false);
  });
});

describe("ask with screening", () => {
  const ask = async (respond: (s: string, u: string, call: number) => string) => {
    const { box, caller, model } = await makeBox({ respond });
    const { sealed } = await sealThrough(box, caller);
    const result = await box.ask(await token(caller.privateKey, { purpose: "ask" }), {
      providerId: "acme-hosting",
      providerName: "Acme Hosting",
      versionId: "v1",
      sealed,
      question: "Should I use two caching plugins?",
    });
    return { result, model };
  };

  it("asks once for a rewrite, then returns the rewrite", async () => {
    const { result, model } = await ask((_s, _u, call) => (call === 1 ? COPIED : PARAPHRASE));
    expect(model.calls).toHaveLength(2);
    expect(result).toEqual({
      answer: PARAPHRASE,
      usedEntryIds: ["cache-plugins", "plugin-updates"],
      screened: true,
    });
  });

  it("refuses when the rewrite still copies", async () => {
    const { result, model } = await ask(() => COPIED);
    expect(model.calls).toHaveLength(2);
    expect(result).toEqual({ refused: "screened" });
  });
});
