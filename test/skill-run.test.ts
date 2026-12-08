import { afterEach, describe, expect, it, vi } from "vitest";
import { LocalKeyService } from "../src/adapters/local/key-service.ts";
import type { RespondWithTools } from "../src/adapters/local/model.ts";
import { MAX_RESUMED_STEPS_PER_RUN, MAX_SKILL_STEPS } from "../src/box/box.ts";
import { encryptForBox } from "../src/client/encrypt-for-box.ts";
import { providerKeyName } from "../src/config.ts";
import { STATE_PURPOSE } from "../src/crypto/run-state.ts";
import { setLogSink } from "../src/log.ts";
import { KEY, makeBox, PROVIDER, SKILL, sealThrough, token } from "./helpers.ts";

const ITEM = "skill-audit";
const TOOLS = [
  {
    name: "list_plugins",
    description: "Lists the site's active plugins.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "check_plugin",
    description: "Looks up one plugin.",
    inputSchema: {
      type: "object",
      properties: { slug: { type: "string" } },
      required: ["slug"],
    },
  },
];
const OUTPUT =
  "Two cache tools are active and clash: WP Rocket and W3 Total Cache. Keep WP Rocket, switch the other off, then clear the cache and recheck speed.";

/** Two tool-call steps, then a final output. */
const twoSteps: RespondWithTools = (_system, _turns, _tools, call) => {
  if (call === 1) return { calls: [{ name: "list_plugins", input: {} }] };
  if (call === 2)
    return {
      calls: [
        { name: "check_plugin", input: { slug: "wp-rocket" } },
        { name: "check_plugin", input: { slug: "w3-total-cache" } },
      ],
    };
  return OUTPUT;
};

/** The same script as twoSteps, chosen by the conversation so far, so it survives a restart. */
const byTurns: RespondWithTools = (_system, turns) => {
  const answered = turns.filter((turn) => turn.role === "tool").length;
  return twoSteps(_system, turns, [], answered + 1);
};

type Made = Awaited<ReturnType<typeof makeBox>>;

async function setup(options: Parameters<typeof makeBox>[0] = {}) {
  const made = await makeBox({ tools: twoSteps, ...options });
  const { sealed } = await sealThrough(made.box, made.caller, SKILL, "skill", "sk1");
  return { ...made, sealed };
}

async function step(
  made: Made & { sealed: unknown },
  extra: Record<string, unknown> = {},
  claims: {
    purpose?: "skill_run" | "ask";
    itemId?: string;
    /** null: a token without a spaceId. */
    spaceId?: string | null;
    runId?: string;
  } = {},
  now = Date.now(),
) {
  const { spaceId = "s1", ...rest } = claims;
  return made.box.skillRun(
    await token(
      made.caller.privateKey,
      { purpose: "skill_run", itemId: ITEM, ...(spaceId === null ? {} : { spaceId }), ...rest },
      now,
    ),
    {
      providerId: PROVIDER,
      itemId: ITEM,
      versionId: "sk1",
      sealed: made.sealed,
      providerName: "Acme Hosting",
      task: "Audit the caching plugins on my site.",
      context: "The site runs WordPress 6.9.",
      tools: TOOLS,
      ...extra,
    },
  );
}

describe("skill runs", () => {
  afterEach(() => setLogSink(() => {}));

  it("runs two tool-call steps, then returns a screened output; the skill never leaves", async () => {
    const lines: string[] = [];
    setLogSink((line) => lines.push(line));
    const made = await setup();
    const first = await step(made);
    expect(first).toMatchObject({
      status: "tool_calls",
      calls: [{ id: "c1_0", name: "list_plugins", input: {} }],
    });
    if (!("state" in first)) throw new Error("no state");

    const second = await step(made, {
      state: first.state,
      toolResults: [{ id: "c1_0", output: "wp-rocket, w3-total-cache, yoast", isError: false }],
    });
    expect(second).toMatchObject({
      status: "tool_calls",
      calls: [
        { id: "c2_0", name: "check_plugin", input: { slug: "wp-rocket" } },
        { id: "c2_1", name: "check_plugin", input: { slug: "w3-total-cache" } },
      ],
    });
    if (!("state" in second)) throw new Error("no state");

    const done = await step(made, {
      state: second.state,
      toolResults: [
        { id: "c2_1", output: "Page cache plugin.", isError: false },
        { id: "c2_0", output: "Page cache plugin.", isError: false },
      ],
    });
    expect(done).toEqual({ status: "done", output: OUTPUT, screened: true });

    // The model had the skill's instructions; the bot saw none of them, nor did the logs.
    expect(made.model.toolCalls).toHaveLength(3);
    expect(made.model.toolCalls[0]?.system).toContain(SKILL.body);
    expect(made.model.toolCalls[0]?.tools.map((tool) => tool.name)).toEqual([
      "list_plugins",
      "check_plugin",
    ]);
    const lastTurns = made.model.toolCalls[2]?.turns ?? [];
    expect(lastTurns.map((turn) => turn.role)).toEqual(["user", "model", "tool", "model", "tool"]);
    // Results go back in the order the model made the calls.
    expect(lastTurns[4]).toMatchObject({
      role: "tool",
      results: [{ name: "check_plugin" }, { name: "check_plugin" }],
    });
    for (const out of [first, second, done].map((value) => JSON.stringify(value)))
      expect(out).not.toContain("one call per plugin");
    const logged = lines.join("\n");
    for (const secret of ["one call per plugin", "Audit the caching", "wp-rocket", OUTPUT])
      expect(logged).not.toContain(secret);
    expect(logged).toContain('"event":"skill_run"');

    // One use for the whole run, counted per item.
    const receipt = await made.box.receipt(
      await token(made.caller.privateKey, { purpose: "receipt" }),
      { providerId: PROVIDER, keyName: KEY, since: "2026-11-01T00:00:00Z" },
    );
    const today = new Date().toISOString().slice(0, 10);
    expect(receipt.payload.usesByItem).toEqual({ [ITEM]: { [today]: 1 } });
    expect(receipt.payload.usesByDay).toEqual({ [today]: 1 });
  });

  it("refuses a call to a tool the bot did not offer", async () => {
    const made = await setup({
      tools: () => ({ calls: [{ name: "delete_site", input: {} }] }),
    });
    expect(await step(made)).toEqual({ refused: "model_declined" });
  });

  it("screens every tool call's input against the skill body", async () => {
    const made = await setup({
      tools: () => ({
        calls: [{ name: "check_plugin", input: { slug: SKILL.body.slice(0, 160) } }],
      }),
    });
    expect(await step(made)).toEqual({ refused: "screened" });
  });

  it("screens the output, with one rewrite", async () => {
    const copied = await setup({ tools: () => SKILL.body });
    expect(await step(copied)).toEqual({ refused: "screened" });
    expect(copied.model.toolCalls).toHaveLength(2);
    expect(copied.model.toolCalls[1]?.tools).toEqual([]);

    const rewritten = await setup({
      tools: (_s, _t, _tools, call) => (call === 1 ? SKILL.body : OUTPUT),
    });
    expect(await step(rewritten)).toEqual({ status: "done", output: OUTPUT, screened: true });
  });

  it("stops at 20 steps", async () => {
    const made = await setup({ tools: () => ({ calls: [{ name: "list_plugins", input: {} }] }) });
    let result = await step(made);
    let steps = 1;
    while ("state" in result) {
      const id = result.calls[0]?.id ?? "";
      result = await step(made, {
        state: result.state,
        toolResults: [{ id, output: "none", isError: false }],
      });
      steps += 1;
    }
    expect(result).toEqual({ refused: "too_many_steps" });
    expect(steps).toBe(MAX_SKILL_STEPS);
    expect(made.model.toolCalls).toHaveLength(MAX_SKILL_STEPS);
  });

  it("checks tool results against the calls it is waiting on, and binds state to the item", async () => {
    const made = await setup();
    const first = await step(made);
    if (!("state" in first)) throw new Error("no state");
    await expect(
      step(made, {
        state: first.state,
        toolResults: [{ id: "c9_9", output: "x", isError: false }],
      }),
    ).rejects.toMatchObject({ code: "bad_request" });
    await expect(step(made, { state: first.state })).rejects.toMatchObject({
      code: "bad_request",
    });
    expect(
      await made.box.skillRun(
        await token(made.caller.privateKey, { purpose: "skill_run", spaceId: "s1" }),
        {
          providerId: PROVIDER,
          itemId: "another-skill",
          versionId: "sk1",
          sealed: made.sealed,
          providerName: "Acme Hosting",
          task: "Audit.",
          tools: TOOLS,
          state: first.state,
          toolResults: [{ id: "c1_0", output: "x", isError: false }],
        },
      ),
    ).toEqual({ refused: "expired" });
  });

  it("rejects malformed tools", async () => {
    const made = await setup();
    for (const tools of [
      [{ name: "has space", description: "", inputSchema: {} }],
      [TOOLS[0], TOOLS[0]],
      [{ ...TOOLS[0], extra: true }],
      Array.from({ length: 41 }, (_, i) => ({ ...TOOLS[0], name: `t${i}` })),
    ])
      await expect(step(made, { tools })).rejects.toMatchObject({ code: "bad_request" });
  });
});

describe("skill run tokens", () => {
  it("needs the skill_run purpose, and a token's itemId must match the body", async () => {
    const made = await setup();
    await expect(step(made, {}, { purpose: "ask" })).rejects.toMatchObject({
      code: "wrong_purpose",
    });
    await expect(step(made, {}, { itemId: "other-skill" })).rejects.toMatchObject({
      code: "wrong_item",
      status: 403,
    });
    // itemId is optional in the token.
    const noItem = await made.box.skillRun(
      await token(made.caller.privateKey, { purpose: "skill_run" }),
      {
        providerId: PROVIDER,
        itemId: ITEM,
        versionId: "sk1",
        sealed: made.sealed,
        providerName: "Acme Hosting",
        task: "Audit.",
        tools: TOOLS,
      },
    );
    expect(noItem).toHaveProperty("status", "tool_calls");
    // A skill_run token is not an ask token.
    await expect(
      made.box.ask(await token(made.caller.privateKey, { purpose: "skill_run" }), {
        providerId: PROVIDER,
        providerName: "Acme Hosting",
        versionId: "v1",
        sealed: made.sealed,
        question: "photo sizes?",
      }),
    ).rejects.toMatchObject({ code: "wrong_purpose" });
  });
});

describe("skill run ceilings", () => {
  it("count a run once, per space and per provider, apart from asks", async () => {
    const made = await setup({
      limits: { skillRunsPerSpacePerDay: 1, skillRunsPerProviderPerDay: 2, asksPerSpacePerDay: 1 },
    });
    const first = await step(made, {}, { spaceId: "s1" });
    if (!("state" in first)) throw new Error("no state");
    // The run's later steps do not count again.
    expect(
      await step(
        made,
        { state: first.state, toolResults: [{ id: "c1_0", output: "x", isError: false }] },
        { spaceId: "s1" },
      ),
    ).toHaveProperty("status", "tool_calls");
    expect(await step(made, {}, { spaceId: "s1" })).toEqual({ refused: "ceiling" });
    expect(await step(made, {}, { spaceId: "s2" })).toHaveProperty("status");
    expect(await step(made, {}, { spaceId: "s3" })).toEqual({ refused: "ceiling" });
    // Asks have their own ceilings.
    expect(made.box.counters.takeAsk(PROVIDER, "s1")).toBe(true);
  });
});

describe("skill run state, sealed under the provider's key", () => {
  afterEach(() => vi.restoreAllMocks());
  const HOUR = 3_600_000;
  const results = (id: string) => [{ id, output: "none", isError: false }];

  /** KMS unwraps of run keys (not of sealed copies), counted on the test KMS fake. */
  function countStateUnwraps() {
    const spy = vi.spyOn(LocalKeyService.prototype, "unwrap");
    return () =>
      spy.mock.calls.filter(([, , aad]) => new TextDecoder().decode(aad).startsWith(STATE_PURPOSE))
        .length;
  }

  it("survives a restart: a fresh box with the same KMS key resumes the run", async () => {
    const start = Date.now();
    const made = await setup({ tools: byTurns, now: () => start });
    const first = await step(made, {}, { runId: "r1" }, start);
    if (!("state" in first)) throw new Error("no state");
    expect(first.state).toMatch(/^v2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    // Nothing of the conversation shows in the state.
    expect(first.state).not.toContain(Buffer.from("Audit").toString("base64url").slice(0, 5));

    // Three days later, after a restart (same KMS key, new box process and keys).
    let now = start + 72 * HOUR;
    const unwraps = countStateUnwraps();
    const restarted = await makeBox({
      caller: made.caller,
      masterKey: made.masterKey,
      tools: byTurns,
      now: () => now,
    });
    const again = { ...restarted, sealed: made.sealed };
    const second = await step(
      again,
      { state: first.state, toolResults: results("c1_0") },
      { runId: "r1" },
      now,
    );
    expect(second).toMatchObject({ status: "tool_calls", calls: [{ id: "c2_0" }, { id: "c2_1" }] });
    if (!("state" in second)) throw new Error("no state");
    // The same run key, a fresh IV.
    expect(second.state.split(".")[1]).toBe(first.state.split(".")[1]);
    expect(second.state.split(".")[2]).not.toBe(first.state.split(".")[2]);

    now += 60_000;
    const done = await step(
      again,
      {
        state: second.state,
        toolResults: [
          { id: "c2_0", output: "x", isError: false },
          { id: "c2_1", output: "y", isError: false },
        ],
      },
      { runId: "r1" },
      now,
    );
    expect(done).toEqual({ status: "done", output: OUTPUT, screened: true });
    // One KMS unwrap for the run key; the next step used the key kept in memory.
    expect(unwraps()).toBe(1);

    // A box whose KMS key is not the provider's (not an attested box) cannot open it.
    const stranger = await makeBox({ caller: made.caller, tools: byTurns, now: () => now });
    expect(
      await step(
        { ...stranger, sealed: made.sealed },
        { state: first.state, toolResults: results("c1_0") },
        { runId: "r1" },
        now,
      ),
    ).toEqual({ refused: "expired" });
  });

  it("expires SKILL_RUN_STATE_TTL_HOURS after the first step, never extended", async () => {
    const start = Date.now();
    let now = start;
    const made = await setup({ tools: byTurns, now: () => now });
    const first = await step(made, {}, {}, now);
    if (!("state" in first)) throw new Error("no state");

    // Default 7 days: still good a day before.
    now = start + 167 * HOUR;
    const second = await step(made, { state: first.state, toolResults: results("c1_0") }, {}, now);
    if (!("state" in second)) throw new Error("no state");
    // The new state keeps the first step's expiry.
    now = start + 168 * HOUR;
    expect(
      await step(
        made,
        { state: second.state, toolResults: [...results("c2_0"), ...results("c2_1")] },
        {},
        now,
      ),
    ).toEqual({ refused: "expired" });
    expect(await step(made, { state: first.state, toolResults: results("c1_0") }, {}, now)).toEqual(
      { refused: "expired" },
    );

    // A shorter setting.
    now = start;
    const short = await setup({ tools: byTurns, now: () => now, skillRunStateTtlHours: 1 });
    const one = await step(short, {}, {}, now);
    if (!("state" in one)) throw new Error("no state");
    now = start + HOUR + 1;
    expect(await step(short, { state: one.state, toolResults: results("c1_0") }, {}, now)).toEqual({
      refused: "expired",
    });
  });

  it("answers expired for another provider, item, version, sealed copy, space or run", async () => {
    const made = await setup({ tools: byTurns });
    const first = await step(made, {}, { runId: "r1" });
    if (!("state" in first)) throw new Error("no state");
    const resume = { state: first.state, toolResults: results("c1_0") };
    const expired = { refused: "expired" };

    // Another provider, with its own sealed copy of the same skill under its own key.
    const OTHER = "otherpress";
    const envelope = await encryptForBox(made.box.keys.drop.jwk, OTHER, "skill", SKILL);
    const otherSeal = await made.box.seal(
      await token(made.caller.privateKey, { purpose: "seal", providerId: OTHER }),
      {
        providerId: OTHER,
        versionId: "sk1",
        keyName: providerKeyName(OTHER),
        kind: "skill",
        envelope,
      },
    );
    expect(
      await made.box.skillRun(
        await token(made.caller.privateKey, {
          purpose: "skill_run",
          providerId: OTHER,
          itemId: ITEM,
          spaceId: "s1",
          runId: "r1",
        }),
        {
          providerId: OTHER,
          itemId: ITEM,
          versionId: "sk1",
          sealed: otherSeal.sealed,
          providerName: "Acme Hosting",
          task: "Audit.",
          tools: TOOLS,
          ...resume,
        },
      ),
    ).toEqual(expired);

    // Another version of the skill.
    const v2 = await sealThrough(made.box, made.caller, SKILL, "skill", "sk2");
    expect(
      await step(made, { ...resume, versionId: "sk2", sealed: v2.sealed }, { runId: "r1" }),
    ).toEqual(expired);
    // Another sealed copy of the same version (another digest).
    const copy = await sealThrough(made.box, made.caller, SKILL, "skill", "sk1");
    expect(await step(made, { ...resume, sealed: copy.sealed }, { runId: "r1" })).toEqual(expired);
    // Another item.
    expect(
      await step(
        made,
        { ...resume, itemId: "other-skill" },
        { runId: "r1", itemId: "other-skill" },
      ),
    ).toEqual(expired);
    // Another space, or none.
    expect(await step(made, resume, { runId: "r1", spaceId: "s2" })).toEqual(expired);
    expect(await step(made, resume, { runId: "r1", spaceId: null })).toEqual(expired);
    // Another run, or none.
    expect(await step(made, resume, { runId: "r2" })).toEqual(expired);
    expect(await step(made, resume)).toEqual(expired);
    // The right one still works.
    expect(await step(made, resume, { runId: "r1" })).toHaveProperty("status", "tool_calls");
  });

  it("answers expired for a changed or made-up state", async () => {
    const made = await setup({ tools: byTurns });
    const first = await step(made, {}, {});
    const other = await step(made, {}, {});
    if (!("state" in first) || !("state" in other)) throw new Error("no state");
    const [, wrapped = "", sealed = ""] = first.state.split(".");
    const [, otherWrapped = "", otherSealed = ""] = other.state.split(".");
    const flip = (text: string, at: number) =>
      text.slice(0, at) + (text[at] === "A" ? "B" : "A") + text.slice(at + 1);
    for (const state of [
      `v2.${wrapped}.${flip(sealed, Math.floor(sealed.length / 2))}`,
      `v2.${flip(wrapped, Math.floor(wrapped.length / 2))}.${sealed}`,
      `v2.${otherWrapped}.${sealed}`,
      `v2.${wrapped}.${otherSealed}`,
      `v1.${wrapped}.${sealed}`,
      `v2.${wrapped}.${sealed.slice(0, 20)}`,
      `${wrapped}${sealed}`,
      "not-a-state",
      "",
    ])
      expect(await step(made, { state, toolResults: results("c1_0") })).toEqual({
        refused: "expired",
      });
    // The real one is untouched.
    expect(await step(made, { state: first.state, toolResults: results("c1_0") })).toHaveProperty(
      "status",
      "tool_calls",
    );
  });

  it("keeps the 20-step cap across a restart, counted inside the state", async () => {
    const always = () => ({ calls: [{ name: "list_plugins", input: {} }] });
    const made = await setup({ tools: always });
    let result = await step(made);
    for (let taken = 1; taken < 10; taken += 1) {
      if (!("state" in result)) throw new Error("no state");
      result = await step(made, {
        state: result.state,
        toolResults: results(result.calls[0]?.id ?? ""),
      });
    }
    const restarted = await makeBox({
      caller: made.caller,
      masterKey: made.masterKey,
      tools: always,
    });
    const again = { ...restarted, sealed: made.sealed };
    let steps = 10;
    while ("state" in result) {
      result = await step(again, {
        state: result.state,
        toolResults: results(result.calls[0]?.id ?? ""),
      });
      steps += 1;
    }
    expect(result).toEqual({ refused: "too_many_steps" });
    expect(steps).toBe(MAX_SKILL_STEPS);
    expect(made.model.toolCalls.length + restarted.model.toolCalls.length).toBe(MAX_SKILL_STEPS);
  });

  it("counts a run once, however often its states are resumed or replayed", async () => {
    const made = await setup({
      tools: byTurns,
      limits: { skillRunsPerSpacePerDay: 1, skillRunsPerProviderPerDay: 1 },
    });
    const first = await step(made);
    if (!("state" in first)) throw new Error("no state");
    // The same state sent twice (a retry): both are steps of the same run, neither a new run.
    const resume = { state: first.state, toolResults: results("c1_0") };
    expect(await step(made, resume)).toHaveProperty("status", "tool_calls");
    const second = await step(made, resume);
    if (!("state" in second)) throw new Error("no state");
    expect(
      await step(made, {
        state: second.state,
        toolResults: [...results("c2_0"), ...results("c2_1")],
      }),
    ).toEqual({ status: "done", output: OUTPUT, screened: true });
    const today = new Date().toISOString().slice(0, 10);
    expect(made.box.counters.usesByItem(PROVIDER, new Date(0), new Date())).toEqual({
      [ITEM]: { [today]: 1 },
    });
    // A new run is a new count, and the ceiling of one is reached.
    expect(await step(made)).toEqual({ refused: "ceiling" });
  });

  it("caps the model steps a replayed state can buy for one run", async () => {
    const made = await setup({ tools: byTurns });
    const first = await step(made);
    if (!("state" in first)) throw new Error("no state");
    const resume = { state: first.state, toolResults: results("c1_0") };
    for (let replay = 0; replay < MAX_RESUMED_STEPS_PER_RUN; replay += 1)
      expect(await step(made, resume)).toHaveProperty("status", "tool_calls");
    expect(await step(made, resume)).toEqual({ refused: "too_many_steps" });
    // No model call for the refused step.
    expect(made.model.toolCalls).toHaveLength(1 + MAX_RESUMED_STEPS_PER_RUN);
    // Other runs are not affected.
    expect(await step(made)).toHaveProperty("status", "tool_calls");
  });
});
