import { describe, expect, it } from "vitest";
import { encryptForBox } from "../src/client/encrypt-for-box.ts";
import { generateBoxKeys, openEnvelope } from "../src/crypto/box-keys.ts";
import { GUIDANCE, PROVIDER } from "./helpers.ts";

describe("drop envelope", () => {
  it("round-trips: client encrypts, box opens", async () => {
    const keys = await generateBoxKeys();
    const envelope = await encryptForBox(keys.drop.jwk, PROVIDER, "guidance", GUIDANCE);
    expect(envelope.v).toBe(1);
    expect(JSON.stringify(envelope)).not.toContain("caching plugin");
    expect(await openEnvelope(keys, envelope, PROVIDER, "guidance")).toEqual(GUIDANCE);
  });

  it("rejects an envelope opened for another provider or kind (AAD mismatch)", async () => {
    const keys = await generateBoxKeys();
    const envelope = await encryptForBox(keys.drop.jwk, PROVIDER, "guidance", GUIDANCE);
    await expect(openEnvelope(keys, envelope, "someone-else", "guidance")).rejects.toMatchObject({
      code: "cannot_open",
    });
    await expect(openEnvelope(keys, envelope, PROVIDER, "skill")).rejects.toMatchObject({
      code: "cannot_open",
    });
  });

  it("says so when the envelope was made for a different box", async () => {
    const oldBox = await generateBoxKeys();
    const newBox = await generateBoxKeys();
    const envelope = await encryptForBox(oldBox.drop.jwk, PROVIDER, "guidance", GUIDANCE);
    await expect(openEnvelope(newBox, envelope, PROVIDER, "guidance")).rejects.toMatchObject({
      code: "drop_key_changed",
    });
  });

  it("rejects a tampered ciphertext", async () => {
    const keys = await generateBoxKeys();
    const envelope = await encryptForBox(keys.drop.jwk, PROVIDER, "guidance", GUIDANCE);
    const flipped = envelope.ciphertext.startsWith("A") ? "B" : "A";
    const tampered = { ...envelope, ciphertext: flipped + envelope.ciphertext.slice(1) };
    await expect(openEnvelope(keys, tampered, PROVIDER, "guidance")).rejects.toMatchObject({
      code: "cannot_open",
    });
  });
});
