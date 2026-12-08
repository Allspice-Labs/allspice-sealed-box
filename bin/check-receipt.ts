#!/usr/bin/env node
/**
 * Check a receipt downloaded from your Provider page, on your own computer.
 *
 *   node bin/check-receipt.ts receipt.json [image digest]
 *
 * receipt.json   the file from "Download receipt": { payload, signature, box }, where `box` is the
 *                identity of the box that signed it (its /v1/identity answer at the time).
 * image digest   the digest published for the release you expect (sha256:...). Without it, the
 *                script prints the attested digest for you to compare yourself.
 *
 * Checks that Google's attestation service signed the box's identity, that it was a production
 * Confidential Space image when the receipt was issued, that the receipt key belongs to that
 * image, and that the receipt was signed with it. The only network call is to Google, for its
 * attestation keys. Uses only Node 24 itself and src/client/verify.ts.
 */
import { readFileSync } from "node:fs";
import { type Ed25519PublicJwk, verifyIdentity, verifyReceipt } from "../src/client/verify.ts";

const DISCOVERY = "https://confidentialcomputing.googleapis.com/.well-known/openid-configuration";

const [receiptPath, expectedDigest] = process.argv.slice(2);
if (!receiptPath) {
  process.stderr.write("usage: node bin/check-receipt.ts <receipt.json> [image digest]\n");
  process.exit(2);
}

type Receipt = {
  payload?: Record<string, unknown>;
  signature?: string;
  box?: {
    boxVersion?: string;
    attestation: string | null;
    dropKey: { jwk: { kty: "EC"; x: string; y: string } };
    receiptKey: { jwk: Ed25519PublicJwk };
  } | null;
};

function fail(message: string): never {
  process.stdout.write(`FAILED: ${message}\n`);
  process.exit(1);
}

const receipt = JSON.parse(readFileSync(receiptPath, "utf8")) as Receipt;
const { payload, signature, box } = receipt;
if (!payload || typeof signature !== "string") fail("the file has no payload and signature");
if (!box) fail("the file has no box identity (receipts issued before 2026-12-08 don't)");

const issuedAt = new Date(String(payload.issuedAt ?? ""));
if (Number.isNaN(issuedAt.getTime())) fail("the payload has no issue time");

const discovery = (await (await fetch(DISCOVERY)).json()) as { jwks_uri?: string };
if (!discovery.jwks_uri) fail("couldn't read Google's attestation configuration");
const jwks = await (await fetch(discovery.jwks_uri)).json();

// The attestation token lasts about an hour; the receipt is checked as of when it was issued.
const digest = expectedDigest ?? String(payload.imageDigest ?? "");
const identity = await verifyIdentity(box, digest, jwks, issuedAt);
if (!identity.ok) fail(`the box identity: ${identity.reason}`);
if (!(await verifyReceipt(payload, signature, box.receiptKey.jwk)))
  fail("the signature isn't the box's");
if (payload.imageDigest !== identity.imageDigest || payload.boxVersion !== box.boxVersion)
  fail("the receipt names a different image or version than the box");

const uses = Object.values((payload.usesByDay ?? {}) as Record<string, number>).reduce(
  (total, count) => total + count,
  0,
);
const changes = payload.keyRuleChanges;
const period = payload.period as { from?: string; to?: string } | undefined;
const lines = [
  "OK: signed by an attested sealed box.",
  `  Box version   ${box.boxVersion}`,
  `  Image digest  ${identity.imageDigest}`,
  expectedDigest
    ? "                (matches the digest you gave)"
    : "                (compare this with the digest published for that release)",
  `  Provider      ${String(payload.providerId)}`,
  `  Period        ${period?.from ?? "?"} to ${period?.to ?? "?"}`,
  `  Uses          ${uses} (counted since ${String(payload.usesCountedSince)})`,
  changes === "couldNotCheck"
    ? "  Key rules     the box couldn't read the audit log for this period"
    : `  Key rules     ${Array.isArray(changes) ? changes.length : 0} change(s)`,
];
if (Array.isArray(changes))
  for (const change of changes) lines.push(`                ${JSON.stringify(change)}`);
process.stdout.write(`${lines.join("\n")}\n`);
