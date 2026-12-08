/**
 * A deterministic fake model for development and tests. By default it writes a short, generic
 * answer that credits the provider and names the newest update date it was shown, without
 * reusing the notes' wording. Tests pass their own `respond` to simulate a model that copies.
 *
 * Skill runs: by default the fake finishes at once with a generic result; tests pass `tools` to
 * script tool calls. Embeddings: by default a hashed bag of words (64 dimensions), so texts
 * sharing words point the same way; tests pass `embed` to script vectors, or "fail".
 */
import { termList } from "../../content/select.ts";
import type {
  EmbedResult,
  Model,
  ModelResult,
  ModelToolCall,
  ToolModelResult,
  ToolSpec,
  Turn,
} from "../../ports.ts";

export type Respond = (system: string, user: string, call: number) => string | ModelResult;

export type RespondWithTools = (
  system: string,
  turns: Turn[],
  tools: ToolSpec[],
  call: number,
) => string | { calls: ModelToolCall[] } | ToolModelResult;

export type Embed = (texts: string[], task: "document" | "query") => (number[] | null)[];

export const defaultRespond: Respond = (system, user) => {
  const provider = /notes from (.+) given below\./.exec(system)?.[1] ?? "The provider";
  const dates = [...user.matchAll(/<note updated="(\d{4}-\d{2}-\d{2})">/g)].map((m) => m[1] ?? "");
  const newest = dates.sort().at(-1) ?? "unknown";
  return `${provider} has advice that fits your situation (last updated ${newest}). Follow the matching step they suggest and check the result afterwards.`;
};

export const defaultRespondWithTools: RespondWithTools = () =>
  "The task is done. The checks found nothing that needs fixing; look again after the next update.";

const LOCAL_DIMENSIONS = 64;

/** Hashed bag of search terms: deterministic, and similar for texts that share words. */
export const hashedEmbed: Embed = (texts) =>
  texts.map((text) => {
    const vector = new Array<number>(LOCAL_DIMENSIONS).fill(0);
    for (const term of termList(text)) {
      let hash = 2166136261;
      for (let i = 0; i < term.length; i += 1)
        hash = Math.imul(hash ^ term.charCodeAt(i), 16777619) >>> 0;
      vector[hash % LOCAL_DIMENSIONS] = (vector[hash % LOCAL_DIMENSIONS] ?? 0) + 1;
    }
    return vector.some((value) => value !== 0) ? vector : null;
  });

export class LocalModel implements Model {
  calls: { system: string; user: string }[] = [];
  toolCalls: { system: string; turns: Turn[]; tools: ToolSpec[] }[] = [];
  embedCalls: { texts: string[]; task: "document" | "query" }[] = [];
  readonly embeddingModel = "local-hash-64";
  private readonly respond: Respond;
  private readonly respondWithTools: RespondWithTools;
  private readonly embedder: Embed | "fail";

  constructor(
    respond: Respond = defaultRespond,
    options: { tools?: RespondWithTools; embed?: Embed | "fail" } = {},
  ) {
    this.respond = respond;
    this.respondWithTools = options.tools ?? defaultRespondWithTools;
    this.embedder = options.embed ?? hashedEmbed;
  }

  async generate(system: string, user: string): Promise<ModelResult> {
    this.calls.push({ system, user });
    const result = this.respond(system, user, this.calls.length);
    return typeof result === "string" ? { ok: true, text: result } : result;
  }

  async generateWithTools(
    system: string,
    turns: Turn[],
    tools: ToolSpec[],
  ): Promise<ToolModelResult> {
    // A copy, as the turns would be serialised on the way to a real model.
    this.toolCalls.push({ system, turns: structuredClone(turns), tools });
    const result = this.respondWithTools(system, turns, tools, this.toolCalls.length);
    if (typeof result === "string")
      return { ok: true, kind: "text", text: result, parts: [{ text: result }] };
    if ("calls" in result && !("ok" in result))
      return {
        ok: true,
        kind: "calls",
        calls: result.calls,
        parts: result.calls.map((call) => ({
          functionCall: { name: call.name, args: call.input },
        })),
      };
    return result;
  }

  async embed(texts: string[], task: "document" | "query"): Promise<EmbedResult> {
    this.embedCalls.push({ texts, task });
    if (this.embedder === "fail")
      return { model: this.embeddingModel, vectors: texts.map(() => null) };
    return { model: this.embeddingModel, vectors: this.embedder(texts, task) };
  }
}
