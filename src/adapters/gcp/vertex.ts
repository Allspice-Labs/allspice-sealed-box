/**
 * Gemini on Vertex AI: the one place provider content leaves the box, over TLS to Google. The
 * host is fixed in code (egress.ts): `aiplatform.googleapis.com` for the global location,
 * `<location>-aiplatform.googleapis.com` otherwise. The environment can choose only the project,
 * the location, the model id and the embedding model id, each checked against a strict pattern
 * (config.ts). Embeddings go to the same host as answers.
 *
 * Content leaves in three kinds of request:
 *  - `generate`: an answer from guidance or library entries. Low temperature, no tools.
 *  - `generateWithTools`: a step of a skill run, with the skill's body in the system
 *    instruction and the bot's tools as function declarations (Gemini function calling).
 *  - `embed`: one library entry (at seal time) or one question (at ask time), for search.
 * No cached content is used. Authenticated with the VM's service account (tokens.ts, token 1),
 * which Allspice controls.
 *
 * Request-response logging: Vertex can be set to copy prompts and answers into a BigQuery table
 * of the project that owns it, which would let Allspice read the content inside prompts. So
 * before sending content to a model the box reads that model's logging setting, at most every
 * five minutes, and refuses to send anything if logging is on or the setting cannot be read.
 * The embedding model is checked the same way.
 */
import type { Egress } from "../../egress.ts";
import type {
  EmbedResult,
  Model,
  ModelResult,
  ModelToolCall,
  ToolModelResult,
  ToolSpec,
  Turn,
} from "../../ports.ts";
import { cachedToken, metadataAccessToken } from "./tokens.ts";

export type VertexConfig = {
  project: string;
  location: string;
  model: string;
  embeddingModel: string;
};

const LOGGING_CHECK_MS = 5 * 60 * 1000;
/**
 * Embedding size. gemini-embedding-001 makes 3,072 dimensions and can be cut down
 * (`outputDimensionality`); 768 is one of the sizes Google recommends and keeps a 5,000-entry
 * index small. The box normalises the vectors itself (src/content/search.ts), as Google's docs
 * say to for sizes below 3,072.
 */
export const EMBEDDING_DIMENSIONS = 768;
/**
 * gemini-embedding-001 takes one input text per `predict` request (text embeddings API
 * reference), so "batched" here means many requests at once, a few at a time.
 */
const EMBED_CONCURRENCY = 8;
const EMBED_ATTEMPTS = 2;
/** After this many failures in a row, give up on the rest: the library is sealed for keywords. */
const EMBED_GIVE_UP_AFTER = 10;

type Part = {
  text?: string;
  thought?: boolean;
  functionCall?: { name?: unknown; args?: unknown; id?: unknown };
  thoughtSignature?: string;
};

type GenerateResponse = {
  candidates?: { finishReason?: string; content?: { parts?: Part[] } }[];
  promptFeedback?: { blockReason?: string };
};

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export class VertexModel implements Model {
  private readonly egress: Egress;
  private readonly config: VertexConfig;
  private readonly tokens: ReturnType<typeof cachedToken>;
  private readonly loggingCheckedAt = new Map<string, number>();

  constructor(egress: Egress, config: VertexConfig) {
    this.egress = egress;
    this.config = config;
    this.tokens = cachedToken(() => metadataAccessToken(egress));
  }

  get embeddingModel(): string {
    return this.config.embeddingModel;
  }

  private modelPath(model = this.config.model): string {
    const { project, location } = this.config;
    return `projects/${project}/locations/${location}/publishers/google/models/${model}`;
  }

  /**
   * GET .../publishers/google/models/<model>:fetchPublisherModelConfig (v1beta1), per
   * https://docs.cloud.google.com/vertex-ai/generative-ai/docs/multimodal/request-response-logging
   * 404 means logging was never configured (off). Otherwise `loggingConfig.enabled` (and
   * `enableOtelLogging`) must not be true. Any other answer: refuse (fail closed).
   * For location "global" the global host is used, which supports logging configuration. The
   * embedding model is checked the same way; if it answers anything other than "off" or 404,
   * embeddings are refused and libraries are sealed for keyword search only.
   */
  private async loggingIsOff(token: string, model = this.config.model): Promise<boolean> {
    if (Date.now() - (this.loggingCheckedAt.get(model) ?? 0) < LOGGING_CHECK_MS) return true;
    const response = await this.egress(
      "vertex",
      `/v1beta1/${this.modelPath(model)}:fetchPublisherModelConfig`,
      { method: "GET", headers: { authorization: `Bearer ${token}` } },
      { vertexLocation: this.config.location },
    );
    if (response.status !== 404) {
      if (!response.ok) return false;
      const body = (await response.json()) as {
        loggingConfig?: { enabled?: boolean; enableOtelLogging?: boolean };
      };
      if (body.loggingConfig?.enabled === true || body.loggingConfig?.enableOtelLogging === true)
        return false;
    }
    this.loggingCheckedAt.set(model, Date.now());
    return true;
  }

  private async post(path: string, body: unknown, token: string): Promise<Response> {
    const response = await this.egress(
      "vertex",
      path,
      {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify(body),
      },
      { vertexLocation: this.config.location },
    );
    if (response.status === 401) this.tokens.reset();
    return response;
  }

  async generate(system: string, user: string): Promise<ModelResult> {
    try {
      const token = await this.tokens.get();
      if (!(await this.loggingIsOff(token))) return { ok: false, code: "unavailable" };
      const response = await this.post(
        `/v1/${this.modelPath()}:generateContent`,
        {
          systemInstruction: { parts: [{ text: system }] },
          contents: [{ role: "user", parts: [{ text: user }] }],
          generationConfig: { temperature: 0.2, maxOutputTokens: 600, candidateCount: 1 },
        },
        token,
      );
      if (!response.ok) return { ok: false, code: "unavailable" };
      const body = (await response.json()) as GenerateResponse;
      if (body.promptFeedback?.blockReason) return { ok: false, code: "blocked" };
      const candidate = body.candidates?.[0];
      if (candidate?.finishReason && !["STOP", "MAX_TOKENS"].includes(candidate.finishReason))
        return { ok: false, code: "blocked" };
      const text = (candidate?.content?.parts ?? [])
        .map((part) => part.text ?? "")
        .join("")
        .trim();
      return text ? { ok: true, text } : { ok: false, code: "empty" };
    } catch {
      return { ok: false, code: "unavailable" };
    }
  }

  /**
   * One step of a skill run, with Gemini function calling (generateContent, v1). Shapes from
   * https://docs.cloud.google.com/vertex-ai/generative-ai/docs/model-reference/function-calling:
   *  - request: `tools: [{ functionDeclarations: [{ name, description, ... }] }]`,
   *    `toolConfig: { functionCallingConfig: { mode: "AUTO" } }`;
   *  - response: parts with `functionCall: { name, args }` (and `id` in v1beta1 for Gemini 3+),
   *    each possibly with a `thoughtSignature` that must go back unchanged in the next turn, so
   *    the model's parts are kept whole and replayed as they came;
   *  - results go back as a `user` turn of `functionResponse: { name, response }` parts, in the
   *    order of the calls, with the call's `id` when it had one.
   * Tool schemas are sent as `parametersJsonSchema` (plain JSON Schema, as the bot's tools carry
   * them). Results use the `{ output }` / `{ error }` keys from Google's SDK samples. Model parts
   * are replayed unchanged, so `thoughtSignature` never needs to be read or rebuilt.
   */
  async generateWithTools(
    system: string,
    turns: Turn[],
    tools: ToolSpec[],
  ): Promise<ToolModelResult> {
    try {
      const token = await this.tokens.get();
      if (!(await this.loggingIsOff(token))) return { ok: false, code: "unavailable" };
      const response = await this.post(
        `/v1/${this.modelPath()}:generateContent`,
        {
          systemInstruction: { parts: [{ text: system }] },
          contents: turns.map(vertexContent),
          ...(tools.length
            ? {
                tools: [
                  {
                    functionDeclarations: tools.map((tool) => ({
                      name: tool.name,
                      description: tool.description,
                      parametersJsonSchema: tool.inputSchema,
                    })),
                  },
                ],
                toolConfig: { functionCallingConfig: { mode: "AUTO" } },
              }
            : {}),
          generationConfig: { temperature: 0.2, maxOutputTokens: 2048, candidateCount: 1 },
        },
        token,
      );
      if (!response.ok) return { ok: false, code: "unavailable" };
      const body = (await response.json()) as GenerateResponse;
      if (body.promptFeedback?.blockReason) return { ok: false, code: "blocked" };
      const candidate = body.candidates?.[0];
      // MALFORMED_FUNCTION_CALL, UNEXPECTED_TOOL_CALL, SAFETY and the like: the model declined.
      if (candidate?.finishReason && !["STOP", "MAX_TOKENS"].includes(candidate.finishReason))
        return { ok: false, code: "blocked" };
      const parts = candidate?.content?.parts ?? [];
      const calls: ModelToolCall[] = [];
      for (const part of parts) {
        const call = part.functionCall;
        if (!call) continue;
        if (typeof call.name !== "string") return { ok: false, code: "blocked" };
        calls.push({
          name: call.name,
          input: isObject(call.args) ? call.args : {},
          ...(typeof call.id === "string" ? { modelCallId: call.id } : {}),
        });
      }
      if (calls.length) return { ok: true, kind: "calls", calls, parts };
      const text = parts
        .filter((part) => !part.thought)
        .map((part) => part.text ?? "")
        .join("")
        .trim();
      return text ? { ok: true, kind: "text", text, parts } : { ok: false, code: "empty" };
    } catch {
      return { ok: false, code: "unavailable" };
    }
  }

  /**
   * Embeddings with `gemini-embedding-001` (or VERTEX_EMBEDDING_MODEL), one text per request:
   * POST .../publishers/google/models/<model>:predict with
   * `{ instances: [{ content, task_type }], parameters: { autoTruncate, outputDimensionality } }`,
   * answer `{ predictions: [{ embeddings: { values: [...] } }] }`. Documented in
   * https://docs.cloud.google.com/vertex-ai/generative-ai/docs/model-reference/text-embeddings-api
   * (task types RETRIEVAL_DOCUMENT for entries, RETRIEVAL_QUERY for questions; input past
   * 2,048 tokens is truncated).
   * The docs' REST example uses us-central1; if the global host answers 404 for this model, set
   * VERTEX_LOCATION to a region.
   */
  async embed(texts: string[], task: "document" | "query"): Promise<EmbedResult> {
    const model = this.config.embeddingModel;
    const vectors: (number[] | null)[] = texts.map(() => null);
    try {
      if (!(await this.loggingIsOff(await this.tokens.get(), model))) return { model, vectors };
    } catch {
      return { model, vectors };
    }
    let next = 0;
    let failuresInARow = 0;
    const worker = async () => {
      while (next < texts.length && failuresInARow < EMBED_GIVE_UP_AFTER) {
        const index = next;
        next += 1;
        const vector = await this.embedOne(texts[index] as string, task);
        vectors[index] = vector;
        failuresInARow = vector ? 0 : failuresInARow + 1;
      }
    };
    await Promise.all(
      Array.from({ length: Math.min(EMBED_CONCURRENCY, texts.length) }, () => worker()),
    );
    return { model, vectors };
  }

  private async embedOne(text: string, task: "document" | "query"): Promise<number[] | null> {
    for (let attempt = 0; attempt < EMBED_ATTEMPTS; attempt += 1) {
      if (attempt) await sleep(500 * attempt);
      try {
        const response = await this.post(
          `/v1/${this.modelPath(this.config.embeddingModel)}:predict`,
          {
            instances: [
              {
                content: text,
                task_type: task === "document" ? "RETRIEVAL_DOCUMENT" : "RETRIEVAL_QUERY",
              },
            ],
            parameters: { autoTruncate: true, outputDimensionality: EMBEDDING_DIMENSIONS },
          },
          await this.tokens.get(),
        );
        if (!response.ok) {
          if (response.status === 429 || response.status >= 500 || response.status === 401)
            continue;
          return null;
        }
        const body = (await response.json()) as {
          predictions?: { embeddings?: { values?: unknown } }[];
        };
        const values = body.predictions?.[0]?.embeddings?.values;
        if (
          Array.isArray(values) &&
          values.length === EMBEDDING_DIMENSIONS &&
          values.every((value) => typeof value === "number" && Number.isFinite(value))
        )
          return values as number[];
        return null;
      } catch {
        // Network error or timeout: try again.
      }
    }
    return null;
  }
}

/** A box turn as a Vertex `Content`. Model turns are replayed exactly as the model sent them. */
function vertexContent(turn: Turn): { role: "user" | "model"; parts: unknown[] } {
  if (turn.role === "user") return { role: "user", parts: [{ text: turn.text }] };
  if (turn.role === "model")
    return { role: "model", parts: Array.isArray(turn.parts) ? turn.parts : [] };
  return {
    role: "user",
    parts: turn.results.map((result) => ({
      functionResponse: {
        name: result.name,
        ...(result.modelCallId ? { id: result.modelCallId } : {}),
        response: result.isError ? { error: result.output } : { output: result.output },
      },
    })),
  };
}
