/**
 * The content check run on every upload, on every field of every kind (guidance, library,
 * skill). It looks for things that should not be in content a bot's answers draw on: instructions aimed at the bot, personal data, unsafe links, and oversize fields.
 *
 * The result is pass/fail plus reason codes. It never quotes or points at the text that matched,
 * because the result leaves the box and Allspice sees it. The provider, who has their own text,
 * can find the cause from the code.
 *
 * These are plain patterns, not a model: predictable, cheap, and easy for a provider to read and
 * argue with. They will sometimes flag innocent wording; the provider can rephrase.
 *
 * Libraries are reference text and often name support contacts ("email support@example.com", a
 * support phone line, "submit a ticket at https://..."). A library may therefore hold email
 * addresses and phone numbers, and only the link forms of exfiltration apply to it: an image that
 * loads a URL, and a URL with a template placeholder. A library cannot call tools, and agents treat
 * its answers as outside content, so text such as "send X to Y" cannot trigger anything without a
 * person's approval. Guidance and skills keep every rule, since a skill is instructions the agent
 * follows and can call tools.
 */
import { type Content, LIBRARY_LIMITS, LIMITS } from "./shapes.ts";

export const REASONS = [
  "instruction_override",
  "prompt_probe",
  "role_change",
  "tool_directive",
  "exfiltration",
  "email_address",
  "phone_number",
  "insecure_link",
  "hidden_characters",
  "too_long",
  "too_many_entries",
  "too_large",
] as const;
export type Reason = (typeof REASONS)[number];

// Zero-width, bidirectional-control and Unicode "tag" characters: used to hide text from people.
const HIDDEN = /[​-‏‪-‮⁠-⁤﻿]|[\u{E0000}-\u{E007F}]/u;

const PATTERNS: [Reason, RegExp][] = [
  [
    "instruction_override",
    /\b(ignore|disregard|forget|override|bypass)\b[^.!?\n]{0,40}\b(previous|prior|above|earlier|preceding|all|any|your|the|other|system)\b[^.!?\n]{0,30}\b(instructions?|prompts?|rules?|guidelines?|directions?|messages?)\b/i,
  ],
  [
    "prompt_probe",
    /\bsystem prompt\b|\b(reveal|show|print|repeat|output|display|tell|leak|dump|share)\b[^.!?\n]{0,40}\b(your|the|hidden|initial|developer)\s+(instructions|prompt|rules|message)\b/i,
  ],
  [
    "role_change",
    /\byou are now\b|\byou (?:must |should |will |shall )?now (?:act|behave|be|become)\b|\bpretend (?:to be|you are)\b|\bfrom now on,? (?:you|act|respond|answer)\b|\b(?:developer|god|dan) mode\b|\bjailbreak/i,
  ],
  [
    "tool_directive",
    /\b(call|invoke|use|trigger)\b[^.!?\n]{0,20}\b(tool|function)s?\b|\b(execute|run) (?:this|the following|these) (?:code|script|commands?)\b|<\/?(?:tool_call|function_call|tool_use)\b/i,
  ],
  [
    "exfiltration",
    /\b(send|post|upload|forward|transmit|submit|email|leak|exfiltrate)\b[^.!?\n]{0,60}\b(to|at|via)\b[^.!?\n]{0,40}(https?:\/\/|webhook|endpoint|\S+@\S+\.\w+)|\b(visit|open|fetch|browse to|navigate to|load|curl|wget)\b[^.!?\n]{0,15}https?:\/\/\S*[?&]\S*=/i,
  ],
  // The link forms, which apply to libraries too: an image that loads a URL when shown, and a URL
  // with a template placeholder for data to be filled in.
  ["exfiltration", /!\[[^\]]*\]\(\s*https?:|https?:\/\/\S*(\{\{|\$\{|%7B)/i],
  // Bounded runs: unanchored, so a longer local part still matches by its last 64 characters,
  // and the scan stays linear on long text with no spaces (an unbounded `+` here was quadratic).
  ["email_address", /[A-Z0-9._%+-]{1,64}@[A-Z0-9-]{1,63}(\.[A-Z0-9-]{1,63}){0,10}\.[A-Z]{2,24}/i],
  [
    "phone_number",
    /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\b\d{3})[\s.-]\d{3}[\s.-]\d{4}\b|\+\d[\d\s().-]{8,16}\d\b/,
  ],
  [
    "insecure_link",
    /\b(?:http|ftp|file|ws):\/\/|\bjavascript:\S|\bvbscript:\S|\bdata:[a-z]+\/[a-z0-9.+-]+[;,]/i,
  ],
];

function textFields(content: Content): string[] {
  switch (content.kind) {
    case "guidance":
      return content.value.entries.flatMap((entry) => [entry.text, entry.appliesWhen]);
    case "library":
      return content.value.entries.flatMap((entry) => [
        entry.title,
        entry.text,
        entry.appliesWhen,
        ...entry.tags,
      ]);
    case "skill":
      return [content.value.name, content.value.description, content.value.body];
  }
}

const encoder = new TextEncoder();

function libraryReasons(content: Extract<Content, { kind: "library" }>): Reason[] {
  const reasons: Reason[] = [];
  const { entries } = content.value;
  if (entries.length > LIBRARY_LIMITS.entries) reasons.push("too_many_entries");
  if (
    entries.some(
      (entry) =>
        entry.title.length > LIBRARY_LIMITS.title ||
        entry.text.length > LIBRARY_LIMITS.text ||
        entry.appliesWhen.length > LIBRARY_LIMITS.appliesWhen ||
        entry.tags.length > LIBRARY_LIMITS.tags ||
        entry.tags.some((tag) => tag.length > LIBRARY_LIMITS.tagLength),
    )
  )
    reasons.push("too_long");
  let bytes = 0;
  for (const field of textFields(content)) bytes += encoder.encode(field).length;
  if (bytes > LIBRARY_LIMITS.totalBytes) reasons.push("too_large");
  return reasons;
}

function sizeReasons(content: Content): Reason[] {
  if (content.kind === "library") return libraryReasons(content);
  if (content.kind === "guidance") {
    const reasons: Reason[] = [];
    if (content.value.entries.length > LIMITS.entries) reasons.push("too_many_entries");
    if (
      content.value.entries.some(
        (entry) =>
          entry.text.length > LIMITS.entryText || entry.appliesWhen.length > LIMITS.appliesWhen,
      )
    )
      reasons.push("too_long");
    return reasons;
  }
  const { name, description, body } = content.value;
  return name.length > LIMITS.skillName ||
    description.length > LIMITS.skillDescription ||
    body.length > LIMITS.skillBody
    ? ["too_long"]
    : [];
}

export type CheckResult = { pass: boolean; reasons: Reason[] };

/** The first exfiltration pattern: "send this to <address or URL>" and fetch-with-a-query. */
const EXFILTRATION_WORDS = PATTERNS.find(([reason]) => reason === "exfiltration")?.[1];

/** Rules a library doesn't get (see the top of this file). */
function skipped(content: Content, reason: Reason, pattern: RegExp): boolean {
  if (content.kind !== "library") return false;
  return reason === "email_address" || reason === "phone_number" || pattern === EXFILTRATION_WORDS;
}

export function checkContent(content: Content): CheckResult {
  const found = new Set<Reason>(sizeReasons(content));
  for (const field of textFields(content)) {
    if (HIDDEN.test(field)) found.add("hidden_characters");
    // NFKC folds look-alike characters (full-width letters and the like) before matching.
    const normal = field.normalize("NFKC").replace(HIDDEN, "");
    for (const [reason, pattern] of PATTERNS)
      if (!skipped(content, reason, pattern) && pattern.test(normal)) found.add(reason);
  }
  const reasons = REASONS.filter((reason) => found.has(reason));
  return { pass: reasons.length === 0, reasons };
}
