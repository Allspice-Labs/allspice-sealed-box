import { describe, expect, it } from "vitest";
import { signCallerToken, verifyCallerToken } from "../src/crypto/caller-token.ts";
import { callerKeys, PROVIDER } from "./helpers.ts";

const now = new Date("2026-12-07T12:00:00Z");
const nowSeconds = now.getTime() / 1000;
const expected = { purpose: "ask" as const, providerId: PROVIDER };

describe("caller tokens", async () => {
  const keys = await callerKeys();
  const sign = (claims: object) =>
    signCallerToken(keys.privateKey, {
      purpose: "ask",
      providerId: PROVIDER,
      exp: nowSeconds + 60,
      ...claims,
    });

  it("accepts a valid token", async () => {
    const claims = await verifyCallerToken(
      keys.publicKey,
      await sign({ spaceId: "s1" }),
      expected,
      now,
    );
    expect(claims).toMatchObject({ purpose: "ask", providerId: PROVIDER, spaceId: "s1" });
  });

  it("rejects expired tokens and tokens that live longer than five minutes", async () => {
    await expect(
      verifyCallerToken(keys.publicKey, await sign({ exp: nowSeconds - 1 }), expected, now),
    ).rejects.toMatchObject({ code: "token_expired" });
    await expect(
      verifyCallerToken(keys.publicKey, await sign({ exp: nowSeconds + 301 }), expected, now),
    ).rejects.toMatchObject({ code: "token_expired" });
  });

  it("rejects the wrong purpose and the wrong provider", async () => {
    await expect(
      verifyCallerToken(keys.publicKey, await sign({ purpose: "seal" }), expected, now),
    ).rejects.toMatchObject({ code: "wrong_purpose" });
    await expect(
      verifyCallerToken(keys.publicKey, await sign({ providerId: "other" }), expected, now),
    ).rejects.toMatchObject({ code: "wrong_provider" });
  });

  it("rejects a token signed by another key, a tampered token, and no token", async () => {
    const other = await callerKeys();
    const forged = await signCallerToken(other.privateKey, {
      purpose: "ask",
      providerId: PROVIDER,
      exp: nowSeconds + 60,
    });
    await expect(verifyCallerToken(keys.publicKey, forged, expected, now)).rejects.toMatchObject({
      code: "unauthorized",
    });
    const good = await sign({});
    const [body, signature] = good.split(".") as [string, string];
    const tamperedBody = Buffer.from(
      JSON.stringify({ purpose: "ask", providerId: PROVIDER, exp: nowSeconds + 200 }),
    ).toString("base64url");
    expect(body).not.toBe(tamperedBody);
    await expect(
      verifyCallerToken(keys.publicKey, `${tamperedBody}.${signature}`, expected, now),
    ).rejects.toMatchObject({ code: "unauthorized" });
    await expect(verifyCallerToken(keys.publicKey, undefined, expected, now)).rejects.toMatchObject(
      { code: "unauthorized" },
    );
  });
});

describe("caller tokens (0.2)", async () => {
  const keys = await callerKeys();
  const sign = (claims: object) =>
    signCallerToken(keys.privateKey, {
      purpose: "skill_run",
      providerId: PROVIDER,
      exp: nowSeconds + 60,
      ...claims,
    });
  const run = { purpose: "skill_run" as const, providerId: PROVIDER, itemId: "skill1" };

  it("accepts the skill_run purpose, with or without an itemId claim", async () => {
    expect(await verifyCallerToken(keys.publicKey, await sign({}), run, now)).toMatchObject({
      purpose: "skill_run",
    });
    expect(
      await verifyCallerToken(keys.publicKey, await sign({ itemId: "skill1" }), run, now),
    ).toMatchObject({ itemId: "skill1" });
  });

  it("rejects an itemId claim that differs from the body's, or when the body has none", async () => {
    await expect(
      verifyCallerToken(keys.publicKey, await sign({ itemId: "skill2" }), run, now),
    ).rejects.toMatchObject({ code: "wrong_item" });
    await expect(
      verifyCallerToken(
        keys.publicKey,
        await sign({ purpose: "ask", itemId: "lib1" }),
        expected,
        now,
      ),
    ).rejects.toMatchObject({ code: "wrong_item" });
  });

  it("rejects a malformed itemId claim and a skill_run token used for asks", async () => {
    await expect(
      verifyCallerToken(keys.publicKey, await sign({ itemId: "bad id" }), run, now),
    ).rejects.toMatchObject({ code: "unauthorized" });
    await expect(
      verifyCallerToken(keys.publicKey, await sign({}), expected, now),
    ).rejects.toMatchObject({ code: "wrong_purpose" });
  });
});
