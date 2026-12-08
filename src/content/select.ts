/**
 * Picks the guidance entries relevant to a question: plain keyword overlap, done inside the box,
 * no search service. Words from `text` and `appliesWhen` both count; `appliesWhen` counts double
 * because the provider wrote it to say when the entry matters.
 */
import type { GuidanceEntry } from "./shapes.ts";
import { words } from "./words.ts";

export const MAX_ENTRIES_PER_ANSWER = 5;

const STOPWORDS = new Set(
  (
    "the and for are but not you your with this that have has had was were will would can could " +
    "should what when where which who why how does did doing into from about than then them they " +
    "their there these those its it's our out all any some just also very more most much many my " +
    "me i a an of to in on at by or if is be as do so up no yes get got"
  ).split(" "),
);

/** Crude stemming: enough that "plugins" meets "plugin" and "caching" meets "cache". */
function stem(word: string): string {
  return word.replace(/(ing|ed|es|s)$/, "").replace(/e$/, "");
}

/** Search terms of a text, in order and with repeats: stemmed words of 3+ letters, no stopwords. */
export function termList(text: string): string[] {
  return words(text)
    .filter((word) => word.length >= 3 && !STOPWORDS.has(word))
    .map(stem);
}

function terms(text: string): Set<string> {
  return new Set(termList(text));
}

export function selectEntries(
  entries: GuidanceEntry[],
  question: string,
  facts: Record<string, string> = {},
): GuidanceEntry[] {
  const questionTerms = terms(question);
  const factTerms = terms(Object.values(facts).join(" "));
  const scored = entries.map((entry, index) => {
    const body = terms(entry.text);
    const when = terms(entry.appliesWhen);
    let score = 0;
    for (const term of questionTerms) score += (body.has(term) ? 1 : 0) + (when.has(term) ? 2 : 0);
    for (const term of factTerms) score += body.has(term) || when.has(term) ? 0.5 : 0;
    return { entry, index, score };
  });
  return scored
    .filter((item) => item.score > 0)
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .slice(0, MAX_ENTRIES_PER_ANSWER)
    .map((item) => item.entry);
}
