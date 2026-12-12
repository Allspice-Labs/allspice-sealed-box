#!/usr/bin/env node
/**
 * Encrypt your content for the sealed box on your own computer, without Allspice's web page.
 *
 *   node bin/seal-upload.ts <identity.json> <providerId> <kind> <content.json> > envelope.json
 *
 * identity.json  the box's /v1/identity answer (Allspice shows it on your Provider page). Check
 *                it first: see README, "Verify the box".
 * kind           guidance, library, library-delta or skill
 * content.json   guidance:      {"entries":[{"id","text","appliesWhen","updated"}]}
 *                library:       {"entries":[{"id","title","text","appliesWhen","tags","updated"}]}
 *                library-delta: {"upsert":[library entries],"remove":["entry id", ...]}
 *                skill:         {"name","description","body"}
 *
 * Prints the envelope; paste or upload it on your Provider page. Uses only Node 24 itself and
 * src/client/encrypt-for-box.ts (no other code, no network). With a 0.3.0 box (its identity lists
 * `dropKey.hybrid`) the envelope is version 2, post-quantum (Node 24 has ML-KEM-768).
 */
import { readFileSync } from "node:fs";
import {
  type EnvelopeKind,
  encryptForBox,
  type HybridDropKey,
} from "../src/client/encrypt-for-box.ts";

const KINDS: readonly string[] = ["guidance", "library", "library-delta", "skill"];
const [identityPath, providerId, kind, contentPath] = process.argv.slice(2);
if (!identityPath || !providerId || !kind || !KINDS.includes(kind) || !contentPath) {
  process.stderr.write(
    "usage: node bin/seal-upload.ts <identity.json> <providerId> <guidance|library|library-delta|skill> <content.json>\n",
  );
  process.exit(2);
}

const identity = JSON.parse(readFileSync(identityPath, "utf8")) as {
  dropKey?: {
    jwk?: { kty: "EC"; crv: "P-256"; x: string; y: string };
    hybrid?: HybridDropKey;
  };
};
if (!identity.dropKey?.jwk) {
  process.stderr.write("identity.json has no dropKey.jwk\n");
  process.exit(2);
}
const content = JSON.parse(readFileSync(contentPath, "utf8")) as unknown;
const envelope = await encryptForBox(
  identity.dropKey.jwk,
  providerId,
  kind as EnvelopeKind,
  content,
  identity.dropKey.hybrid,
);
if (identity.dropKey.hybrid && envelope.v !== 2)
  process.stderr.write("note: this Node has no ML-KEM-768, so the envelope is version 1\n");
process.stdout.write(`${JSON.stringify(envelope, null, 2)}\n`);
