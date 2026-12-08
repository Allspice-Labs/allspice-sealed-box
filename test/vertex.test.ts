/** The Vertex adapter's requests, against a fake egress: hosts, paths and body shapes. */
import { describe, expect, it } from "vitest";
import { EMBEDDING_DIMENSIONS, VertexModel } from "../src/adapters/gcp/vertex.ts";
import type { Destination, Egress } from "../src/egress.ts";

type Seen = { destination: Destination; path: string; body: unknown };

function fakeEgress(answer: (path: string, body: unknown) => unknown, loggingOn = false) {
  const seen: Seen[] = [];
  const egress: Egress = async (destination, path, init) => {
    const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
    seen.push({ destination, path, body });
    if (destination === "metadata")
      return Response.json({ access_token: "token", expires_in: 3600 });
    if (path.endsWith(":fetchPublisherModelConfig"))
      return loggingOn
        ? Response.json({ loggingConfig: { enabled: true } })
        : new Response("", { status: 404 });
    return Response.json(answer(path, body));
  };
  return { egress, seen };
}

const config = {
  project: "alli-sealed",
  location: "global",
  model: "gemini-4-hydrogen",
  embeddingModel: "gemini-embedding-001",
};
const vector = Array.from({ length: EMBEDDING_DIMENSIONS }, (_, i) => (i % 7) - 3);

describe("Vertex embeddings", () => {
  it("sends one text per predict request, to the embedding model, on the Vertex host", async () => {
    const { egress, seen } = fakeEgress(() => ({
      predictions: [{ embeddings: { values: vector } }],
    }));
    const model = new VertexModel(egress, config);
    const result = await model.embed(["first entry", "second entry"], "document");
    expect(result.model).toBe("gemini-embedding-001");
    expect(result.vectors).toEqual([vector, vector]);
    const predicts = seen.filter((call) => call.path.endsWith(":predict"));
    expect(predicts.map((call) => call.path)).toEqual([
      "/v1/projects/alli-sealed/locations/global/publishers/google/models/gemini-embedding-001:predict",
      "/v1/projects/alli-sealed/locations/global/publishers/google/models/gemini-embedding-001:predict",
    ]);
    expect(predicts[0]?.body).toEqual({
      instances: [{ content: "first entry", task_type: "RETRIEVAL_DOCUMENT" }],
      parameters: { autoTruncate: true, outputDimensionality: EMBEDDING_DIMENSIONS },
    });
    expect(new Set(seen.map((call) => call.destination))).toEqual(new Set(["metadata", "vertex"]));
    // The embedding model's logging setting was checked before any text was sent.
    expect(seen.findIndex((call) => call.path.includes("gemini-embedding-001:fetch"))).toBeLessThan(
      seen.findIndex((call) => call.path.endsWith(":predict")),
    );
  });

  it("sends nothing when the embedding model's logging is on", async () => {
    const { egress, seen } = fakeEgress(() => ({}), true);
    const result = await new VertexModel(egress, config).embed(["text"], "query");
    expect(result.vectors).toEqual([null]);
    expect(seen.some((call) => call.path.endsWith(":predict"))).toBe(false);
  });

  it("gives null for a vector of the wrong size", async () => {
    const { egress } = fakeEgress(() => ({ predictions: [{ embeddings: { values: [1, 2] } }] }));
    expect((await new VertexModel(egress, config).embed(["x"], "query")).vectors).toEqual([null]);
  });
});

describe("Vertex function calling", () => {
  const tools = [
    {
      name: "check_plugin",
      description: "Looks up one plugin.",
      inputSchema: { type: "object", properties: { slug: { type: "string" } } },
    },
  ];
  const modelParts = [
    {
      functionCall: { name: "check_plugin", args: { slug: "wp-rocket" } },
      thoughtSignature: "sig",
    },
  ];

  it("declares the tools, parses calls and keeps the model's parts whole", async () => {
    const { egress, seen } = fakeEgress(() => ({
      candidates: [{ finishReason: "STOP", content: { role: "model", parts: modelParts } }],
    }));
    const result = await new VertexModel(egress, config).generateWithTools(
      "system",
      [{ role: "user", text: "task" }],
      tools,
    );
    expect(result).toEqual({
      ok: true,
      kind: "calls",
      calls: [{ name: "check_plugin", input: { slug: "wp-rocket" } }],
      parts: modelParts,
    });
    const request = seen.find((call) => call.path.endsWith(":generateContent"));
    expect(request?.path).toBe(
      "/v1/projects/alli-sealed/locations/global/publishers/google/models/gemini-4-hydrogen:generateContent",
    );
    expect(request?.body).toMatchObject({
      systemInstruction: { parts: [{ text: "system" }] },
      contents: [{ role: "user", parts: [{ text: "task" }] }],
      tools: [
        {
          functionDeclarations: [
            {
              name: "check_plugin",
              description: "Looks up one plugin.",
              parametersJsonSchema: tools[0]?.inputSchema,
            },
          ],
        },
      ],
      toolConfig: { functionCallingConfig: { mode: "AUTO" } },
    });
  });

  it("replays model turns as they came and sends results as functionResponse parts", async () => {
    const { egress, seen } = fakeEgress(() => ({
      candidates: [
        {
          finishReason: "STOP",
          content: { parts: [{ text: "thinking", thought: true }, { text: "All done." }] },
        },
      ],
    }));
    const result = await new VertexModel(egress, config).generateWithTools(
      "system",
      [
        { role: "user", text: "task" },
        { role: "model", parts: modelParts, calls: [{ name: "check_plugin" }] },
        {
          role: "tool",
          results: [{ name: "check_plugin", output: "a cache plugin", isError: false }],
        },
      ],
      tools,
    );
    expect(result).toMatchObject({ ok: true, kind: "text", text: "All done." });
    const request = seen.find((call) => call.path.endsWith(":generateContent"));
    const contents = (request?.body as { contents: unknown[] } | undefined)?.contents ?? [];
    expect(contents[1]).toEqual({ role: "model", parts: modelParts });
    expect(contents[2]).toEqual({
      role: "user",
      parts: [
        { functionResponse: { name: "check_plugin", response: { output: "a cache plugin" } } },
      ],
    });
  });

  it("treats a malformed function call as declined", async () => {
    const { egress } = fakeEgress(() => ({
      candidates: [{ finishReason: "MALFORMED_FUNCTION_CALL", content: { parts: [] } }],
    }));
    expect(
      await new VertexModel(egress, config).generateWithTools(
        "s",
        [{ role: "user", text: "t" }],
        tools,
      ),
    ).toEqual({ ok: false, code: "blocked" });
  });
});
