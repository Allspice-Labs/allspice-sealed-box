import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { GCP_ENV_VARS, gcpConfigFromEnv, providerKeyName } from "../src/config.ts";
import { makeEgress, vertexHost } from "../src/egress.ts";

const GOOD = {
  CALLER_PUBLIC_KEY: "A".repeat(43),
  WIP_PROVIDER_AUDIENCE:
    "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/sealed-box/providers/attestation-verifier",
  VERTEX_PROJECT: "alli-sealed",
};

describe("configuration", () => {
  it("the Dockerfile allows exactly the env vars the box reads", () => {
    const dockerfile = readFileSync(new URL("../Dockerfile", import.meta.url), "utf8");
    const label = /tee\.launch_policy\.allow_env_override"?="([^"]*)"/.exec(dockerfile)?.[1];
    expect(label?.split(",").sort()).toEqual([...GCP_ENV_VARS].sort());
    expect(dockerfile).toMatch(/tee\.launch_policy\.log_redirect"?="always"/);
  });

  it("applies defaults", () => {
    expect(gcpConfigFromEnv(GOOD)).toMatchObject({
      vertex: { project: "alli-sealed", location: "global", model: "gemini-4-hydrogen" },
      limits: { asksPerProviderPerDay: 2000, asksPerSpacePerDay: 100 },
    });
  });

  it("rejects values that could steer traffic", () => {
    for (const bad of [
      { VERTEX_LOCATION: "evil.example.com/" },
      { VERTEX_LOCATION: "us-central1.evil" },
      { VERTEX_PROJECT: "x/../../y" },
      { VERTEX_MODEL: "gemini@evil.example" },
      { WIP_PROVIDER_AUDIENCE: "https://evil.example" },
    ])
      expect(() => gcpConfigFromEnv({ ...GOOD, ...bad })).toThrow();
  });

  it("builds Vertex hosts only under googleapis.com", () => {
    expect(vertexHost("global")).toBe("aiplatform.googleapis.com");
    expect(vertexHost("europe-west4")).toBe("europe-west4-aiplatform.googleapis.com");
    expect(() => vertexHost("evil.com#")).toThrow();
  });

  it("egress refuses paths that could change the host", async () => {
    const seen: string[] = [];
    const egress = makeEgress(async (input) => {
      seen.push(String(input));
      return new Response("{}");
    });
    for (const path of ["//evil.example/x", "/@evil.example", "\\evil", "x"])
      expect(() => egress("kms", path, {})).toThrow();
    await egress("vertex", "/v1/projects/p", {}, { vertexLocation: "global" });
    expect(seen).toEqual(["https://aiplatform.googleapis.com/v1/projects/p"]);
  });

  it("names each provider's key after the provider, in the fixed keys project", () => {
    expect(providerKeyName("acme-hosting")).toBe(
      "projects/alli-sealed-keys/locations/us-central1/keyRings/providers/cryptoKeys/acme-hosting",
    );
    expect(() => providerKeyName("../other")).toThrow();
  });
});

describe("configuration (0.2)", () => {
  it("defaults the embedding model and the skill-run ceilings", () => {
    expect(gcpConfigFromEnv(GOOD)).toMatchObject({
      vertex: { embeddingModel: "gemini-embedding-001" },
      limits: { skillRunsPerProviderPerDay: 5000, skillRunsPerSpacePerDay: 200 },
    });
    expect(
      gcpConfigFromEnv({
        ...GOOD,
        SKILL_RUNS_PER_PROVIDER_PER_DAY: "10",
        SKILL_RUNS_PER_SPACE_PER_DAY: "3",
      }).limits,
    ).toMatchObject({ skillRunsPerProviderPerDay: 10, skillRunsPerSpacePerDay: 3 });
  });

  it("rejects values that could steer embeddings or break ceilings", () => {
    for (const bad of [
      { VERTEX_EMBEDDING_MODEL: "gemini@evil.example" },
      { VERTEX_EMBEDDING_MODEL: "../x" },
      { SKILL_RUNS_PER_SPACE_PER_DAY: "-1" },
      { SKILL_RUNS_PER_PROVIDER_PER_DAY: "1e9" },
    ])
      expect(() => gcpConfigFromEnv({ ...GOOD, ...bad })).toThrow();
  });

  it("reads SKILL_RUN_STATE_TTL_HOURS: default 7 days, 1 to 720 hours", () => {
    expect(gcpConfigFromEnv(GOOD).skillRunStateTtlHours).toBe(168);
    expect(
      gcpConfigFromEnv({ ...GOOD, SKILL_RUN_STATE_TTL_HOURS: "720" }).skillRunStateTtlHours,
    ).toBe(720);
    expect(
      gcpConfigFromEnv({ ...GOOD, SKILL_RUN_STATE_TTL_HOURS: "1" }).skillRunStateTtlHours,
    ).toBe(1);
    for (const bad of ["0", "721", "999", "1000", "-1", "1.5", "7d", "abc"])
      expect(() => gcpConfigFromEnv({ ...GOOD, SKILL_RUN_STATE_TTL_HOURS: bad })).toThrow(
        /SKILL_RUN_STATE_TTL_HOURS/,
      );
  });

  it("embedding requests go to the same Vertex host as answers", async () => {
    const seen: string[] = [];
    const egress = makeEgress(async (input) => {
      seen.push(String(input));
      return new Response("{}");
    });
    await egress(
      "vertex",
      "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-embedding-001:predict",
      {},
      { vertexLocation: "us-central1" },
    );
    expect(new URL(seen[0] ?? "").host).toBe("us-central1-aiplatform.googleapis.com");
  });
});
