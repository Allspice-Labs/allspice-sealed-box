/**
 * Screens a model answer before it leaves the box, so answers carry the provider's expertise but
 * not their wording. An answer fails if, after lowercasing and stripping punctuation:
 *  - any run of 12 or more consecutive words also appears in an opened entry, or
 *  - more than 30% of the answer's 5-word runs appear in the opened entries.
 * The screen compares against every entry of the version, not only those sent to the model.
 *
 * Skill runs use the same screen against the skill's body, for the final output and for every
 * tool call's input (a tool call could otherwise carry the instructions out of the box).
 */
import { ngrams, words } from "./words.ts";

export const LONG_RUN_WORDS = 12;
export const SHORT_RUN_WORDS = 5;
export const MAX_SHORT_RUN_SHARE = 0.3;

export type ScreenResult = { pass: true } | { pass: false; code: "long_run" | "overlap" };

export type ScreenIndex = { long: Set<string>; short: Set<string> };

/** Built once per opened version and cached with it. */
export function screenIndexOf(fields: Iterable<string>): ScreenIndex {
  const long = new Set<string>();
  const short = new Set<string>();
  for (const field of fields) {
    const list = words(field);
    for (const gram of ngrams(list, LONG_RUN_WORDS)) long.add(gram);
    for (const gram of ngrams(list, SHORT_RUN_WORDS)) short.add(gram);
  }
  return { long, short };
}

/** The index of a guidance version or a library: every entry's wording, titles and tags too. */
export function screenIndex(
  entries: { text: string; appliesWhen: string; title?: string; tags?: string[] }[],
): ScreenIndex {
  return screenIndexOf(
    entries.flatMap((entry) => [
      ...(entry.title === undefined ? [] : [entry.title]),
      entry.text,
      entry.appliesWhen,
      ...(entry.tags ?? []),
    ]),
  );
}

export function screenAnswer(answer: string, index: ScreenIndex): ScreenResult {
  const list = words(answer);
  if (ngrams(list, LONG_RUN_WORDS).some((gram) => index.long.has(gram)))
    return { pass: false, code: "long_run" };
  const short = ngrams(list, SHORT_RUN_WORDS);
  if (short.length) {
    const copied = short.filter((gram) => index.short.has(gram)).length;
    if (copied / short.length > MAX_SHORT_RUN_SHARE) return { pass: false, code: "overlap" };
  }
  return { pass: true };
}

/** A tool call's input, screened as text: every key and value, as the model wrote them. */
export function screenToolInput(input: unknown, index: ScreenIndex): ScreenResult {
  return screenAnswer(JSON.stringify(input) ?? "", index);
}
