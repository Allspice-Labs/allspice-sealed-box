import { describe, expect, it } from "vitest";
import { LocalKeyService } from "../src/adapters/local/key-service.ts";
import { openSealed, seal } from "../src/crypto/sealed.ts";
import { GUIDANCE, KEY, PROVIDER } from "./helpers.ts";

const keys = new LocalKeyService(crypto.getRandomValues(new Uint8Array(32)));
const context = { providerId: PROVIDER, kind: "guidance" as const, versionId: "v1" };

describe("sealed copy", () => {
  it("round-trips", async () => {
    const sealed = await seal(keys, KEY, context, GUIDANCE);
    expect(Object.keys(sealed).sort()).toEqual(["ciphertext", "iv", "keyName", "v", "wrappedDek"]);
    expect(await openSealed(keys, sealed, context)).toEqual(GUIDANCE);
  });

  it("will not open under another version, provider or kind (AAD mismatch)", async () => {
    const sealed = await seal(keys, KEY, context, GUIDANCE);
    for (const other of [
      { ...context, versionId: "v2" },
      { ...context, providerId: "other" },
      { ...context, kind: "skill" as const },
    ])
      await expect(openSealed(keys, sealed, other)).rejects.toMatchObject({ code: "cannot_open" });
  });

  it("will not open with a different key name", async () => {
    const sealed = await seal(keys, KEY, context, GUIDANCE);
    await expect(
      openSealed(keys, { ...sealed, keyName: `${KEY}-other` }, context),
    ).rejects.toMatchObject({ code: "cannot_open" });
  });
});
