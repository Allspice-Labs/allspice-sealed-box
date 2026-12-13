# Box API

This describes the box's routes in detail: content kinds and limits, sealing, asks, skill runs,
sending a sealed copy by reference, caller tokens, and counting. The README has the overview.

Providers' guideline libraries and skills are always sealed. Profiles, bots and routines are not
handled by the box.

## What the box never returns

No route returns provider text. The box returns only:

- sealed copies;
- check results (pass/fail and reason codes);
- public facts: entry ids (labels the provider chose), a skill's name and description;
- screened answers and skill outputs;
- tool calls (see "Skill runs");
- receipts.

## Content kinds

| kind       | shape                                                            | public facts      |
| ---------- | ---------------------------------------------------------------- | ----------------- |
| `guidance` | `{ entries: [{ id, text, appliesWhen, updated }] }`, ≤30 × 500   | count, ids        |
| `library`  | `{ entries: [{ id, title, text, appliesWhen, tags, updated }] }` | count, ids        |
| `skill`    | `{ name, description, body }`                                    | name, description |

### Library limits

| Field             | Limit                                           |
| ----------------- | ----------------------------------------------- |
| Entries           | 5,000                                           |
| `title`           | 200 characters                                  |
| `text`            | 8,000 characters                                |
| `appliesWhen`     | 1,000 characters                                |
| `tags`            | up to 10, each 40 characters (`[A-Za-z0-9 _-]`) |
| All text together | 20 MB                                           |
| `id`              | `ENTRY_ID`                                      |

Titles and tags are sealed like the text; only ids are public.

### Skill limits

| Field         | Limit             |
| ------------- | ----------------- |
| `name`        | 80 characters     |
| `description` | 300 characters    |
| `body`        | 40,000 characters |

### Checks

The content check (`check.ts`) runs on every field of every kind. The size reasons cover the new
limits.

A library may hold email addresses and phone numbers (a business's support contacts), and only the
link forms of `exfiltration` apply to it: an image that loads a URL, and a URL with a template
placeholder. Guidance and skills keep every rule.

## Seal: `POST /v1/seal`

A body with `kind: "library"` may carry `base` (the previous sealed copy) and an envelope that holds
a delta, `{ upsert: Entry[], remove: id[] }`, instead of a whole library. The box:

1. opens the base;
2. applies the delta;
3. checks the result;
4. seals a new version.

Providers can add, replace or remove entries without re-uploading everything; they can't read
entries back (nobody can).

When there is no `base`, the envelope holds a whole library.

**Search index.** At seal time the box computes one embedding per entry, from title, appliesWhen,
tags and text, with Vertex (`VERTEX_EMBEDDING_MODEL`, default `gemini-embedding-001`, batched). The
embeddings are stored inside the sealed payload. A delta reuses the embeddings of unchanged entries.
If embeddings are unavailable, the library is sealed without them and search uses keywords only. The
fact `searchIndex: "full" | "keywords"` is public.

## Ask: `POST /v1/ask`

`kind: "library"` or `"guidance"`, plus `itemId`, the library id used for counting. For a library
the box:

1. finds candidate entries by hybrid search: BM25 over title, appliesWhen, tags and text, plus
   cosine similarity on the question's embedding, combined by rank;
2. takes the top 8 entries;
3. answers with the model;
4. screens the answer as for guidance (12-word runs, 5-gram overlap), with one rewrite.

The answer is `{ answer, usedEntryIds, screened: true }` or the same refusals as guidance.

## Skill runs: `POST /v1/skill/run`

A skill runs as a sealed sub-agent. The bot hands it a task; the skill's instructions stay in the
box.

**Request:**

```
{ providerId, itemId, versionId, sealed, providerName,
  task (≤8,000), context? (≤20,000: what the bot knows that the task needs),
  tools: [{ name, description, inputSchema }] (≤40: the tools the bot may run for it),
  state? (opaque, from the previous step), toolResults?: [{ id, output (≤50,000), isError }] }
```

**Response**, one of:

- `{ status: "tool_calls", calls: [{ id, name, input }], state }`: Allspice Agents runs these tools
  with its usual approval rules, then calls again with `state` and `toolResults`;
- `{ status: "done", output, screened: true }`;
- `{ refused: "ceiling" | "screened" | "model_declined" | "expired" | "too_many_steps" }`.

**Rules:**

- `state` is opaque to the caller: a string of at most 4,000,000 characters to store and send back
  unchanged with the next step. A person can approve a tool call hours or days later; the state
  survives box restarts and a later box release whose image digest is also admitted to the
  provider's key.
- `state` is sealed under the provider's own Cloud KMS key, the same key and IAM rule as sealed
  copies, so only an attested box can open it; Allspice can't. Format:
  `"v2." base64url(wrappedDek) "." base64url(iv || AES-256-GCM ciphertext)`. At the run's first step
  the box makes a fresh run DEK and wraps it with the provider's key; every later step re-encrypts
  with the same run DEK and a fresh IV. The associated data (for the KMS wrap and the AES-GCM) is
  `"allspice-skill-state/v2" \0 providerId \0 itemId \0 versionId`. The box keeps an unwrapped run
  DEK in memory for up to 15 minutes, so a fast run calls KMS once, not every step.
- `state` expires `SKILL_RUN_STATE_TTL_HOURS` after the run's first step (default 168, 7 days; at
  most 720). The expiry is set once and never extended.
- `state` continues only the run it was made for. Inside it the box records, and checks at every
  step, the providerId, itemId, versionId, the sealed copy's digest, and the first step's caller
  token's `spaceId` and `runId` (or their absence). Later steps' tokens must carry the same
  `spaceId` and `runId` as the first step's.
- An expired state, a state that doesn't match the call (provider, item, version, sealed copy, space
  or run), a changed state and anything that isn't a state all answer `expired`. Start the run
  again. A KMS outage is not `expired`: it answers HTTP 502 `key_unavailable`, and the same state
  can be sent again later.
- A run has at most 20 steps, counted inside the state. Sending the same state twice (a retry after
  a network error) is allowed: each call is a step, and the step count it carries is the one from
  that state, so replaying a state repeats work but never takes a run past 20 steps. A box process
  also takes at most 40 resumed steps for any one run, whichever of its states they resume; past
  that the run answers `too_many_steps`.
- The output and every tool call's `input` are screened against the skill body, the same way answers
  are (so a tool call can't carry the instructions out).
- A tool named in a call must be one of the tools Allspice Agents offered.
- The model runs with Gemini function calling (the model adapter gains `generateWithTools`).
- What Allspice Agents can see: which tools a skill calls and with what input, and the final output.
  Never the skill's text.

## Sending a sealed copy by reference

A library's sealed copy can be about 35 MB, too heavy to send with every question. `/v1/ask` and
`/v1/skill/run` accept `sealedRef: { versionId, digest }` in place of `sealed` (never both):

- `versionId` must equal the body's `versionId`.
- `digest` is `base64url(SHA-256(wrappedDek + "\0" + ciphertext))` over the sealed copy's two
  fields, the same value the box keys its cache of opened content with. Allspice Agents computes it
  with `sealedDigest` or `sealedRef` in `src/client/sealed-ref.ts`.

If the box has that content open (it keeps opened content at most five minutes), for the same kind,
provider, version and digest, it uses it. Otherwise it answers **HTTP 200 `{ needSealed: true }`**,
and the caller sends the same call again once with the full `sealed`. A 200, not a 409, because
nothing is wrong with the call: like a refusal, it is an answer.

- The caller token is checked first, exactly as for a full copy.
- A reference is resolved before anything is counted: a miss counts nothing and is not held against
  a ceiling, so a miss and its retry count once, like a single call with `sealed`.
- The cache key holds the provider id and the version id, so a reference never reaches content
  opened for another provider or version. Only a full copy under the provider's own key is ever
  opened.
- A skill run's `state` stays bound to the sealed copy the run started with: a later step's
  reference must carry that copy's digest.

Body limits: an ask that carries `sealed` may be up to 48 MB; any other ask is limited to 1 MB. (The
server reads up to 48 MB, then applies the 1 MB limit to bodies without `sealed`.) A skill run stays
at 8 MB either way, because its state and tool results can need it.

## Caller token

- New purpose: `skill_run`.
- New optional claim: `itemId`. When present, it must equal the body's `itemId`.
- A skill run's `spaceId` and `runId` claims (each optional) are bound into its state at the first
  step; every later step's token must carry the same values.

## Counting and receipts

- Library asks and skill runs count as uses.
- Ceilings, per day:

  | Use        | Per provider | Per space    |
  | ---------- | ------------ | ------------ |
  | Asks       | 2,000        | 100 (as now) |
  | Skill runs | 5,000        | 200          |

  The skill-run ceilings are the new env vars `SKILL_RUNS_PER_PROVIDER_PER_DAY` and
  `SKILL_RUNS_PER_SPACE_PER_DAY`. A run counts once, at its first step (the call without `state`);
  resumed steps, after a restart too, never count as new runs.

- Receipts add `usesByItem: { [itemId]: { [day]: count } }`. Providers can use these counts for
  billing.
- `usesByDay` stays as it is.

## Who may use an item

Allspice Agents decides who may use a library or skill: the provider's customers or everyone.
Allspice Agents enforces that before every call. The box can't check it, because it doesn't know
Allspice Agents' customers; it does count every use per item and per space, and those counts appear
on the signed receipt.

## 0.3.0: post-quantum

Nothing a 0.2 caller sends changes. 0.3.0 adds:

- **Hybrid drop key.** `/v1/identity` `dropKey` gains `hybrid: { alg:
  "ECDH-ES+ML-KEM-768+HKDF-SHA256+A256GCM", kid, kem: { alg: "ML-KEM-768", publicKey } }`
  (`publicKey`: base64url of the 1184-byte raw key). A seal's envelope may be version 2:
  `{ v: 2, alg, kid, epk, kem, iv, ciphertext }`, where `kem` is the base64url ML-KEM-768
  ciphertext (1088 bytes) and the AES-256-GCM key is HKDF-SHA256 over the P-256 and ML-KEM
  shared secrets together (`src/client/encrypt-for-box.ts` has the exact steps). Version 1
  envelopes still open. A version 2 envelope for an older key answers `drop_key_changed`.
- **TLS key.** `/v1/identity` gains `tlsKey: { alg: "Ed25519", spkiSha256 }`, the base64url
  SHA-256 of the key the TLS listener (port 8443) presents. Callers pin it.
- **Nonces.** The attestation carries four nonces: the drop key, the receipt key, the ML-KEM drop
  key (hex SHA-256 of its raw bytes) and the TLS key (`spkiSha256` in hex).
- **Listeners.** 8443: TLS 1.3, X25519MLKEM768 only. 8080: plain, unless `PLAIN_LISTENER=off`.

## 0.4.0: post-quantum signatures

Nothing a 0.3 caller sends changes. 0.4.0 adds:

- **ML-DSA-65 receipt key.** `/v1/identity` `receiptKey` gains `mldsa: { alg: "ML-DSA-65",
  publicKey }` (`publicKey`: base64url of the 1952-byte raw public key, as WebCrypto's
  `"raw-public"` format exports it). `receiptKey.alg` and `receiptKey.jwk` stay the Ed25519 key.
- **Receipts.** `POST /v1/receipt` answers `{ payload, signature, mldsaSignature }`.
  `mldsaSignature` is the base64url ML-DSA-65 signature (3309 bytes, empty context) over the
  same canonical JSON as `signature`. `signature` is unchanged, so older checkers still work.
- **Nonces.** The attestation carries five nonces: the four of 0.3.0, then the ML-DSA-65 receipt
  key (hex SHA-256 of its raw bytes).
- **TLS key.** `tlsKey.alg` is `"ML-DSA-65"`: the TLS listener's certificate and handshake
  signature use ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18). The pin is still `spkiSha256`.
- **Caller tokens.** A token may have a third part: `claims "." ed25519sig "." mldsasig`, where
  `mldsasig` is the base64url ML-DSA-65 signature over the same first part (4412 characters).
  When the box has `CALLER_MLDSA_PUBLIC_KEY` (base64url raw ML-DSA-65 public key, 2603
  characters), it requires the third part and checks both signatures. Without it, the box checks
  the Ed25519 part as before and ignores a third part, so callers can send hybrid tokens before
  the key is set. The `authorization` header may now be up to 8192 characters.
