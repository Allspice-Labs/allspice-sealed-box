# Allspice Sealed Box

Allspice Agents work for businesses: answering questions, running tasks and handling day-to-day
operations. Providers are the companies those businesses already rely on, such as hosting companies,
IT support firms and agencies. They can add their knowledge to Allspice Agents as guideline
libraries and skills, so a customer's agents can use it.

That knowledge is a provider's own work, and providers should not have to trust Allspice with it.
The sealed box is the only place provider content is ever decrypted and used. Allspice's staff and
servers store it and pass it along, but cannot read it.

This repository is the complete source code of the box. Each release publishes the digest of its
container image, so you can confirm that the box you are talking to runs this code.

## How it works

1. **Upload.** Your content is encrypted in your browser (or on your own machine, see
   [Uploading without our web page](#uploading-without-our-web-page)) to a key that exists only
   inside the running box. Allspice's servers carry the encrypted envelope but cannot open it
   (`src/client/encrypt-for-box.ts`).
2. **Check.** The box opens the envelope and checks the content: its shape, size limits,
   instructions aimed at the agent, hidden characters and non-https links. Guidance and skills are
   also checked for email addresses and phone numbers. The result is pass or fail with reason codes;
   the box never quotes your text back (`src/content/check.ts`).
3. **Seal.** If the check passes, the box encrypts the content under a new data key and wraps that
   key with your provider key in Google Cloud KMS. Allspice stores the sealed copy and can back it
   up, but cannot decrypt it (`src/crypto/sealed.ts`).
4. **Answer.** When an agent needs your guidance, it sends the box a question and your sealed copy.
   The box decrypts the copy in memory, finds the relevant entries, and has the model (Gemini on
   Google Cloud Vertex AI) answer in its own words, credit you by name, and say when the advice was
   last updated. The answer is then screened: if it repeats 12 or more of your words in a row, or
   too many short phrases, the box asks for one rewrite and otherwise refuses
   (`src/content/screen.ts`). The agent receives the answer, never your text.
5. **Run skills.** An agent can hand one of your skills a task. The skill's instructions stay in the
   box; the agent sees only the tool calls the skill asks it to make and the final result. Each tool
   call's input and the result are screened against the skill's text in the same way.
6. **Receipts.** The box signs receipts showing how often your content was used and every change
   anyone made to the access rules around your key.

The box only ever returns sealed copies, check results, a few public facts (entry counts and ids; a
skill's name and description; whether a library has a full search index), screened answers, skill
tool calls and results, and receipts. No route returns your content.

## Content

| Kind       | Shape                                                            | Limits                                                                                                 |
| ---------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `guidance` | `{ entries: [{ id, text, appliesWhen, updated }] }`              | 30 entries, 500 characters per field                                                                   |
| `library`  | `{ entries: [{ id, title, text, appliesWhen, tags, updated }] }` | 5,000 entries; title 200, text 8,000, appliesWhen 1,000; up to 10 tags of 40 (`[A-Za-z0-9 _-]`); 20 MB |
| `skill`    | `{ name, description, body }`                                    | name 80, description 300, body 40,000                                                                  |

Library titles and tags are sealed along with the text; only entry ids are public. To update a
library you send just the changes, `{ upsert: [entries], remove: [ids] }`, together with the current
sealed copy. The box applies the changes, checks the result and seals a new version. Nobody,
including you, can read entries back out.

When a library is sealed, the box computes a search embedding for each entry with Vertex AI
(`gemini-embedding-001`) and stores it inside the sealed copy. Unchanged entries keep their
embeddings. If embeddings are unavailable, the library is sealed for keyword search only.

A library is reference material, so it may contain support contacts such as an email address or
phone number. Skills are instructions the agent acts on, so every check applies to them.

## API

From 0.3.0 the box also serves every route over TLS on port 8443, with TLS 1.3 and the hybrid
post-quantum key exchange X25519MLKEM768 as the only options. Its TLS key is made inside the
attested image and listed in `/v1/identity` (`tlsKey.spkiSha256`), and Allspice's API pins it. The
plain port 8080 stays until the API has moved; `PLAIN_LISTENER=off` turns it off. From 0.4.0 the
TLS key is ML-DSA-65, so the handshake's signature is post-quantum as well as its key exchange.

All routes take and return JSON, are reachable only from Allspice's internal network, and require a
short-lived token signed by the Allspice API for that route (`src/crypto/caller-token.ts`). From
0.4.0 the token can carry an ML-DSA-65 signature beside the Ed25519 one; when the box is given
`CALLER_MLDSA_PUBLIC_KEY`, it requires both.

| Route                | Returns                                                                         |
| -------------------- | ------------------------------------------------------------------------------- |
| `GET /healthz`       | `{ ok: true }`                                                                  |
| `GET /v1/identity`   | version, image digest, public keys and Google's attestation                     |
| `POST /v1/seal`      | `{ sealed, check, facts }` for guidance, a library, a library change or a skill |
| `POST /v1/ask`       | `{ answer, usedEntryIds, screened: true }` or `{ refused }`                     |
| `POST /v1/skill/run` | tool calls to run, the finished result, or `{ refused }`                        |
| `POST /v1/receipt`   | a signed receipt                                                                |

Request and response details, skill-run state, sending a sealed copy by reference, and usage limits
are in [`docs/API.md`](docs/API.md).

Daily limits, per UTC day: 2,000 asks per provider and 100 per workspace; 5,000 skill runs per
provider and 200 per workspace. A skill run counts once however many steps it takes.

## Who can see what

|                            | Can see                                                                                                                       | Cannot see         |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------ |
| The box                    | Your content, in memory while it is in use (at most five minutes per version, never on disk)                                  |                    |
| Allspice staff and servers | Sealed copies, check results, public facts, answers, skill tool calls and results, receipts                                   | Your content       |
| Google Cloud Vertex AI     | The entries in each prompt and the answer; each library entry once, when it is embedded; a skill's text at each step of a run | Your other entries |

## Security model

**Confidential computing.** The box runs on Google Cloud Confidential Space. The machine's memory is
encrypted by the processor, the production image has no shell or SSH, and nobody can log in.
Google's attestation service signs a statement naming the exact container image (by SHA-256 digest)
that is running and confirming it is not a debug image.

**Keys.** Each provider has its own key in a separate Google Cloud project, `alli-sealed-keys`. The
key's access rule admits only an attested box image: Google's Security Token Service issues a
credential only when the image digest and Confidential Space checks match
(`src/adapters/gcp/tokens.ts`). Allspice's servers and the box machine's own service account have no
access to provider keys. The key name is fixed in code
(`projects/alli-sealed-keys/locations/us-central1/keyRings/providers/cryptoKeys/<provider id>`,
`src/config.ts`), so the box cannot seal your content under any other key.

**Changes to access rules are reported.** Allspice administers the keys project, so it could in
principle change a key's rule. Google records every such change in the Admin Activity audit log,
which cannot be disabled or edited and is kept for 400 days. The box reads that log and lists, on
your receipt, every change to your key, its key ring, the project's permissions (and its folder and
organization) and the identity pool's rule (`src/adapters/gcp/audit-log.ts`). If the log cannot be
read, the receipt says `"couldNotCheck"` rather than reporting no changes. Each new release requires
such a change, so releases appear on receipts too.

**Outbound traffic.** Every outbound call is made from one file, `src/egress.ts`, to a fixed list of
Google hosts. Only the Vertex project, region and model settings affect where content goes, and each
is validated against a strict pattern; Confidential Space refuses any setting not listed in the
`Dockerfile`. Before calling a model, the box confirms that Vertex request and response logging is
off and refuses to call it otherwise (`src/adapters/gcp/vertex.ts`).

**Logs.** The logger accepts only a fixed set of field names and only numbers or short ids as values
(`src/log.ts`). Errors are logged by code, never by message.

## Verifying

### The box

`GET /v1/identity` returns the box's version, its image digest, its public keys (the drop key
uploads are encrypted to, the receipt key receipts are signed with, from 0.3.0 the ML-KEM-768
half of the hybrid drop key and the TLS key, and from 0.4.0 the ML-DSA-65 half of the receipt key)
and Google's attestation token. The token's nonces
are the SHA-256 of each public key, so the token proves those keys were made inside the attested
image. `verifyIdentity` in `src/client/verify.ts` checks all of this:

1. the token is signed by Google's attestation service (keys from
   `https://confidentialcomputing.googleapis.com/.well-known/openid-configuration` → `jwks_uri`),
   and has not expired;
2. it describes a production Confidential Space image (`swname` = `CONFIDENTIAL_SPACE`,
   `dbgstat` = `disabled-since-boot`);
3. its nonces include the hash of the drop key and of the receipt key, and of the ML-KEM drop key
   (`dropKey.hybrid.kem.publicKey`), the TLS key (`tlsKey.spkiSha256`) and the ML-DSA-65 receipt
   key (`receiptKey.mldsa.publicKey`) when the box lists them;
4. its `submods.container.image_digest` equals the digest published for the release.

The box creates new keys each time it starts, so check its identity again after a restart.

### The image

Each release lists its image digest. To check that a digest matches this code, check out the release
tag, build the image with the pinned base images in the `Dockerfile`, and compare digests
(`docker buildx imagetools inspect`). Builds are not byte-for-byte reproducible; if your digest
differs, compare the release's source with the previous release, or request the build log from
Allspice.

### Receipts

The Provider page checks each receipt in your browser. To check one yourself, download it (the file
holds the payload, the signature and the identity of the box that signed it) and run:

```sh
node bin/check-receipt.ts receipt.json sha256:<published digest>
```

The script fetches Google's attestation keys, checks the box identity as of the receipt's issue
time (an attestation token only lasts about an hour, so it can't be checked against the current
time), and then checks the signatures. Leave out the digest to have it printed for you to compare.

From 0.4.0 every receipt carries two signatures over the same bytes: `signature` (Ed25519) and
`mldsaSignature` (ML-DSA-65, post-quantum). The script prints the result of each. It needs Node 24
to check the ML-DSA-65 signature; on a runtime without ML-DSA it checks the Ed25519 signature and
says the other wasn't checked. From your own code:

```ts
import { verifyReceiptSignatures } from "./src/client/verify.ts";
const result = await verifyReceiptSignatures(receipt.payload, receipt, identity.receiptKey);
// { ok, ed25519: "valid" | "invalid", mldsa: "valid" | "invalid" | "unsupported" | "missing" | "absent" }
```

`ok` is true only if the receipt was signed by the box whose identity you verified: the Ed25519
signature is valid, and the ML-DSA-65 signature is valid or couldn't be checked in this runtime.
A receipt whose box lists an ML-DSA-65 key but which has no ML-DSA-65 signature fails. Receipts
from boxes before 0.4.0 have only `signature`; `verifyReceipt(payload, signature, jwk)` still
checks that one alone. In the payload,
an empty `keyRuleChanges` list means nobody changed the rules around your key during the period;
each entry gives the time, the change and who made it. Use counts (`usesByDay`, and `usesByItem` per
library or skill) are kept in memory and restart from zero when the box restarts; `usesCountedSince`
shows when the current count began.

### Uploading without our web page

```sh
node bin/seal-upload.ts identity.json <provider id> <kind> content.json > envelope.json
```

`<kind>` is `guidance`, `library`, `library-delta` or `skill`. `identity.json` is the box's
`/v1/identity` response, which you should verify first. The tool needs only Node 24 and
`src/client/encrypt-for-box.ts`, makes no network calls, and writes the envelope for you to upload.

## Limitations

- Google processes the text it is given. Prompts and answers pass through Vertex AI under Google
  Cloud's terms, as does each library entry when it is embedded and a skill's text during a run.
- Answers carry your expertise; that is their purpose. Screening prevents copying of your wording,
  but someone asking many questions can learn your advice. Daily limits cap volume, and receipts
  show use.
- Uploading through our web page means trusting that page to encrypt to the real box. Use
  `bin/seal-upload.ts` to avoid that.
- Post-quantum uploads need ML-KEM in the browser. A 0.3.0 box opens version 2 envelopes,
  encrypted to its P-256 and ML-KEM-768 keys together, and version 1 envelopes (P-256 only).
  The upload page and `bin/seal-upload.ts` make version 2 where WebCrypto has ML-KEM-768
  (Node 24, current Chrome) and version 1 elsewhere.
- Post-quantum receipt checks need ML-DSA in the runtime. Node 24 has it; where a browser
  doesn't, the Provider page checks the Ed25519 signature and says so.
- Allspice builds and releases the image. Each release has to be admitted to your key's rule, and
  that change appears on your receipts.
- The content check is a set of patterns. It catches common problems and occasionally flags harmless
  wording; it is not a security boundary on its own.
- Agents see what a skill does: which tools it calls, with what input, and its result. Screening
  keeps your wording out of them, but watching many runs reveals how a skill works.
- For libraries, answers are screened against the entries the model was given (up to eight), not the
  whole library.

## Development

Node 24, pnpm, TypeScript (strict, ESM, run directly with Node's type stripping), Vitest and Biome.
No runtime dependencies.

```sh
pnpm install
pnpm check                 # type check
pnpm lint                  # Biome
pnpm test                  # Vitest, local adapters only
pnpm dev                   # local box on :8080 (plain) and :8443 (TLS) with a fake KMS, model and audit log
pnpm build && pnpm start   # production entry point (requires Confidential Space)
```

`src/main.ts` is the production entry point and only builds the Google Cloud adapters; `src/dev.ts`
builds the local ones. Deployment is described in [`docs/DEPLOY.md`](docs/DEPLOY.md).
