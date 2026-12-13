# Deploying the sealed box

How Allspice sets up and releases the box on Google Cloud. Run the steps in order.

Placeholders: `ORG_ID`, `BILLING_ACCOUNT`, `KEYS_PROJECT_NUMBER`, `IMAGE_DIGEST` (`sha256:...`),
`API_PUBLIC_KEY` (Allspice API's raw Ed25519 public key, base64url), `API_SOURCE_RANGE` (the
internal range Allspice's API calls from), `PROVIDER_ID`, `API_PROJECT` and `API_VPC` (the API's
project and network).

Two projects, deliberately separate:

- `alli-sealed` runs the box (VM, image registry, Vertex AI).
- `alli-sealed-keys` holds only provider keys and the workload identity pool. Its project id, key
  location (`us-central1`) and key ring (`providers`) are fixed in `src/config.ts`; if you change
  them here, change them there too (that is a new release).

## 1. Projects and APIs

```sh
gcloud projects create alli-sealed --organization=ORG_ID
gcloud projects create alli-sealed-keys --organization=ORG_ID
gcloud billing projects link alli-sealed --billing-account=BILLING_ACCOUNT
gcloud billing projects link alli-sealed-keys --billing-account=BILLING_ACCOUNT

gcloud services enable compute.googleapis.com confidentialcomputing.googleapis.com \
  artifactregistry.googleapis.com aiplatform.googleapis.com logging.googleapis.com \
  --project=alli-sealed
gcloud services enable cloudkms.googleapis.com iam.googleapis.com sts.googleapis.com \
  iamcredentials.googleapis.com cloudresourcemanager.googleapis.com logging.googleapis.com \
  --project=alli-sealed-keys
```

## 2. Key ring and one key per provider

The key id is the provider id (`src/config.ts`, `providerKeyName`).

```sh
gcloud kms keyrings create providers --location=us-central1 --project=alli-sealed-keys

# Repeat per provider.
gcloud kms keys create PROVIDER_ID --keyring=providers --location=us-central1 \
  --purpose=encryption --protection-level=hsm --project=alli-sealed-keys
```

## 3. Workload identity pool and attestation provider

The provider admits only production Confidential Space tokens on a stable image; the key binding in
step 4 then admits only the released image digest.

```sh
gcloud iam workload-identity-pools create sealed-box --location=global \
  --project=alli-sealed-keys

gcloud iam workload-identity-pools providers create-oidc attestation-verifier \
  --location=global --workload-identity-pool=sealed-box --project=alli-sealed-keys \
  --issuer-uri="https://confidentialcomputing.googleapis.com" \
  --allowed-audiences="https://sts.googleapis.com" \
  --attribute-mapping="google.subject=\"gcpcs::\"+assertion.submods.container.image_digest+\"::\"+assertion.submods.gce.project_number+\"::\"+assertion.submods.gce.instance_id,attribute.image_digest=assertion.submods.container.image_digest" \
  --attribute-condition="assertion.swname == 'CONFIDENTIAL_SPACE' && 'STABLE' in assertion.submods.confidential_space.support_attributes && assertion.dbgstat == 'disabled-since-boot'"
```

The box's `WIP_PROVIDER_AUDIENCE` is then
`//iam.googleapis.com/projects/KEYS_PROJECT_NUMBER/locations/global/workloadIdentityPools/sealed-box/providers/attestation-verifier`
(`gcloud projects describe alli-sealed-keys --format='value(projectNumber)'`).

The `google.subject` mapping follows the Confidential Space docs' example; the `dbgstat` clause also
rejects debug images. To require a signed image as well, add
`['ECDSA_P256_SHA256:FINGERPRINT'].exists(f, f in assertion.submods.container.image_signatures.map(s, s.signature_algorithm+':'+s.key_id))`
(see the docs' "image signatures" section).

## 4. Let the released image, and only it, use the keys

Bind by image digest. Each new release adds a binding for its digest (and the old one is removed
later); both changes appear on every provider's receipt.

```sh
# Repeat per provider key (or bind once on the key ring to cover all provider keys).
gcloud kms keys add-iam-policy-binding PROVIDER_ID --keyring=providers --location=us-central1 \
  --project=alli-sealed-keys --role=roles/cloudkms.cryptoKeyEncrypterDecrypter \
  --member="principalSet://iam.googleapis.com/projects/KEYS_PROJECT_NUMBER/locations/global/workloadIdentityPools/sealed-box/attribute.image_digest/IMAGE_DIGEST"
```

No person, group or service account gets a role on these keys. Keep `alli-sealed-keys` owners to the
minimum and note who they are; any IAM change they make shows on receipts.

### 4a. Bind the box at the key ring (recommended)

Allspice's API makes each provider's key when the provider switches sealing on (step 4b), so a
binding per key would need an IAM change for every new provider. Bind the released image once on the
key ring instead; every key in it, present and future, inherits it. Receipts already report changes
to the key ring, so nothing becomes less visible.

```sh
gcloud kms keyrings add-iam-policy-binding providers --location=us-central1 \
  --project=alli-sealed-keys --role=roles/cloudkms.cryptoKeyEncrypterDecrypter \
  --member="principalSet://iam.googleapis.com/projects/KEYS_PROJECT_NUMBER/locations/global/workloadIdentityPools/sealed-box/attribute.image_digest/IMAGE_DIGEST"
```

With this binding, skip the per-key binding in step 4. Releases add and remove the ring binding the
same way (see "Releasing a new version").

### 4b. Allspice's API: make and switch keys, never use them

Allspice's API (`API_SA`: the service account its VM runs as, in `API_PROJECT`) makes a provider's
key when the provider switches sealing on, disables its versions when they switch it off, and
enables them again if they switch it back on (the bots repository's
`packages/adapters/src/providers/key/gcp-kms/gcp-kms-sealing-keys.ts`). It gets a custom role with
exactly those three permissions, on the key ring only. It never gets encrypt or decrypt, and never
`getIamPolicy` or `setIamPolicy`, so it can't use a key or change who can.

```sh
gcloud iam roles create sealedKeyCreator --project=alli-sealed-keys \
  --title="Sealed key creator" \
  --description="Allspice API: make provider keys and enable or disable their versions" \
  --permissions=cloudkms.cryptoKeys.create,cloudkms.cryptoKeyVersions.list,cloudkms.cryptoKeyVersions.update \
  --stage=GA

gcloud kms keyrings add-iam-policy-binding providers --location=us-central1 \
  --project=alli-sealed-keys \
  --role=projects/alli-sealed-keys/roles/sealedKeyCreator \
  --member="serviceAccount:API_SA"
```

The API's VM must call Cloud KMS with the `cloud-platform` scope. This grant is itself a key-ring
IAM change, so it shows on every receipt issued after it; that is expected. Making a key creates it
with protection level HSM; the API never destroys a key version
(`cloudkms.cryptoKeyVersions.destroy` is not in the role).

`cloudkms.cryptoKeyVersions.update` also lets the API enable a version it disabled. Disabling is the
provider's "Turn off"; the API enables only when the same provider switches sealing on again.
Version state changes are Admin Activity events, but the receipt's `keyRuleChanges` lists IAM
changes only.

### 4c. The API's caller key

The box checks every seal, ask and receipt call against `CALLER_PUBLIC_KEY`. Make the pair once,
keep the private half in Secret Manager for the API, and give the box the public half:

```sh
openssl genpkey -algorithm ed25519 -out caller.pem
# One line: base64 of the PKCS #8 DER (the API also takes the PEM or the bare 32-byte seed).
openssl pkey -in caller.pem -outform DER | base64 | tr -d '\n' > caller.b64
gcloud secrets create sealed-box-caller-key --project=API_PROJECT --data-file=caller.b64
# The raw public key, base64url (43 characters), for CALLER_PUBLIC_KEY in step 9:
openssl pkey -in caller.pem -pubout -outform DER | tail -c 32 | base64 | tr '+/' '-_' | tr -d '='
rm -f caller.pem caller.b64
```

The API reads `SEALED_BOX_CALLER_KEY=gsm:projects/API_PROJECT/secrets/sealed-box-caller-key` and
`SEALED_BOX_URL=http://BOX_INTERNAL_IP:8080`. The API's service account needs
`roles/secretmanager.secretAccessor` on that secret, as for its other `gsm:` settings.

From 0.4.0 the API can also hold an ML-DSA-65 caller key, so its tokens carry a post-quantum
signature as well. Making it needs Node 24 (ML-DSA); any `node:24` container works:

```sh
docker run --rm -v "$PWD":/w -w /w node:24 node -e '
const { writeFileSync } = require("node:fs");
crypto.subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]).then(async (pair) => {
  const seed = Buffer.from(await crypto.subtle.exportKey("raw-seed", pair.privateKey));
  const raw = Buffer.from(await crypto.subtle.exportKey("raw-public", pair.publicKey));
  writeFileSync("caller-mldsa.key", seed.toString("base64url"), { mode: 0o600 });
  console.log(raw.toString("base64url"));
});' > caller-mldsa.pub
# caller-mldsa.key: the private key (base64url of the 32-byte seed), for Secret Manager.
gcloud secrets create sealed-box-caller-mldsa-key --project=API_PROJECT --data-file=caller-mldsa.key
rm -f caller-mldsa.key
# caller-mldsa.pub: the raw public key, base64url (2603 characters), for CALLER_MLDSA_PUBLIC_KEY.
```

The API reads it as `SEALED_BOX_CALLER_MLDSA_KEY` and adds the ML-DSA part only for a box that
reports 0.4.0 or later. Give the box the public half as `CALLER_MLDSA_PUBLIC_KEY` (step 9) only
once the API holds the private half: from then on the box refuses tokens without the ML-DSA part.

## 5. Service account for the VM (no key access)

```sh
gcloud iam service-accounts create sealed-box-vm --project=alli-sealed

SA=sealed-box-vm@alli-sealed.iam.gserviceaccount.com
gcloud projects add-iam-policy-binding alli-sealed --member="serviceAccount:$SA" \
  --role=roles/confidentialcomputing.workloadUser
gcloud projects add-iam-policy-binding alli-sealed --member="serviceAccount:$SA" \
  --role=roles/logging.logWriter
gcloud projects add-iam-policy-binding alli-sealed --member="serviceAccount:$SA" \
  --role=roles/artifactregistry.reader
gcloud projects add-iam-policy-binding alli-sealed --member="serviceAccount:$SA" \
  --role=roles/aiplatform.user

# Receipts: read Admin Activity logs of the keys project, and find its folder/organization.
gcloud projects add-iam-policy-binding alli-sealed-keys --member="serviceAccount:$SA" \
  --role=roles/logging.viewer
gcloud projects add-iam-policy-binding alli-sealed-keys --member="serviceAccount:$SA" \
  --role=roles/browser
# Parents (needed for org-level IAM changes on receipts; needs an org admin):
gcloud organizations add-iam-policy-binding ORG_ID --member="serviceAccount:$SA" \
  --role=roles/logging.viewer
```

The box reads the model's logging setting (`fetchPublisherModelConfig`) before calling it. If asks
answer `model_unavailable`, check that `roles/aiplatform.user` covers that call.

## 6. Vertex AI settings in `alli-sealed`

Request/response logging must stay off (the box refuses to call the model if it is on). Also turn
off Vertex's implicit context caching for the project:

```sh
# v1beta1, regional host, no locations/ segment. The GET should show "disableCache": true.
curl -X PATCH -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  -H "Content-Type: application/json" \
  "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/alli-sealed/cacheConfig" \
  -d '{"name":"projects/alli-sealed/cacheConfig","disableCache":true}'
curl -s -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/alli-sealed/cacheConfig"
```

Restrict `aiplatform.endpoints.setPublisherModelConfig` in `alli-sealed` to release administrators,
so nobody else can turn logging on.

## 7. Build and push the image

```sh
gcloud artifacts repositories create sealed-box --repository-format=docker \
  --location=us --project=alli-sealed
gcloud auth configure-docker us-docker.pkg.dev --quiet

# VERSION is src/version.ts. The Dockerfile pins its base images by digest.
docker buildx build --platform linux/amd64 \
  -t us-docker.pkg.dev/alli-sealed/sealed-box/box:VERSION --push .
docker buildx imagetools inspect us-docker.pkg.dev/alli-sealed/sealed-box/box:VERSION
# Record the digest; it is IMAGE_DIGEST in step 4 and in the release notes.
```

## 8. Network: internal only

```sh
gcloud compute networks create sealed --subnet-mode=custom --project=alli-sealed
gcloud compute networks subnets create sealed-us-central1 --network=sealed \
  --region=us-central1 --range=10.80.0.0/24 --enable-private-ip-google-access \
  --project=alli-sealed
gcloud compute firewall-rules create sealed-box-from-api --network=sealed \
  --direction=INGRESS --action=ALLOW --rules=tcp:8080 \
  --source-ranges=API_SOURCE_RANGE --target-tags=sealed-box --project=alli-sealed
# No other ingress rule: the default denies everything else. The VM gets no external IP and
# reaches Google APIs through Private Google Access.
```

Then peer the API's network (`API_VPC` in `API_PROJECT`) with `sealed`, in both directions. The two
networks' ranges must not overlap:

```sh
gcloud compute networks peerings create api-to-sealed --project=API_PROJECT --network=API_VPC \
  --peer-project=alli-sealed --peer-network=sealed
gcloud compute networks peerings create sealed-to-api --project=alli-sealed --network=sealed \
  --peer-project=API_PROJECT --peer-network=API_VPC
```

`API_SOURCE_RANGE` in the firewall rule above is the API's subnet range.

## 9. Create the Confidential Space VM (production image)

```sh
gcloud compute instances create sealed-box-1 \
  --project=alli-sealed --zone=us-central1-b \
  --confidential-compute-type=SEV --machine-type=n2d-standard-2 \
  --maintenance-policy=MIGRATE --shielded-secure-boot \
  --image-project=confidential-space-images --image-family=confidential-space \
  --service-account=sealed-box-vm@alli-sealed.iam.gserviceaccount.com --scopes=cloud-platform \
  --network=sealed --subnet=sealed-us-central1 --no-address --tags=sealed-box \
  --metadata="^~^tee-image-reference=us-docker.pkg.dev/alli-sealed/sealed-box/box@IMAGE_DIGEST~tee-container-log-redirect=true~tee-restart-policy=Always~tee-env-CALLER_PUBLIC_KEY=API_PUBLIC_KEY~tee-env-WIP_PROVIDER_AUDIENCE=//iam.googleapis.com/projects/KEYS_PROJECT_NUMBER/locations/global/workloadIdentityPools/sealed-box/providers/attestation-verifier~tee-env-VERTEX_PROJECT=alli-sealed~tee-env-VERTEX_LOCATION=global~tee-env-VERTEX_MODEL=gemini-4-hydrogen"
```

Use `--image-family=confidential-space` (production), never `confidential-space-debug`: the debug
image allows SSH, and the identity pool rule above rejects it anyway (`dbgstat`).
`tee-image-reference` uses the digest, not a tag, so the VM runs exactly the released image.

`tee-restart-policy=Always` restarts the box if it exits. A restart makes new box keys and resets
use counts; receipts show `usesCountedSince`.

Optional settings (each has a default in `src/config.ts`; add `~tee-env-NAME=value` to the metadata
only to change one):

| Variable                          | Default                | What it sets                             |
| --------------------------------- | ---------------------- | ---------------------------------------- |
| `VERTEX_LOCATION`                 | `global`               | Vertex location (answers and embeddings) |
| `VERTEX_MODEL`                    | `gemini-4-hydrogen`    | the answering and skill-run model        |
| `VERTEX_EMBEDDING_MODEL`          | `gemini-embedding-001` | library search embeddings                |
| `ASKS_PER_PROVIDER_PER_DAY`       | `2000`                 | ask ceiling per provider                 |
| `ASKS_PER_SPACE_PER_DAY`          | `100`                  | ask ceiling per space                    |
| `SKILL_RUNS_PER_PROVIDER_PER_DAY` | `5000`                 | skill-run ceiling per provider           |
| `SKILL_RUNS_PER_SPACE_PER_DAY`    | `200`                  | skill-run ceiling per space              |
| `SKILL_RUN_STATE_TTL_HOURS`       | `168`                  | skill-run state lifetime, 1–720          |
| `CALLER_MLDSA_PUBLIC_KEY`         | unset                  | 0.4.0: require ML-DSA-65 caller tokens   |

## 10. Check it

From a machine in `API_SOURCE_RANGE`:

```sh
curl http://BOX_INTERNAL_IP:8080/healthz
curl http://BOX_INTERNAL_IP:8080/v1/identity   # attestation must be a JWT, imageDigest = IMAGE_DIGEST
```

Then verify the identity with `verifyIdentity` (README, "Verify the box"), seal a test provider's
guidance, ask one question, and fetch a receipt: it should list the step 4 binding as a
`SetIamPolicy` change.

## Releasing a new version

Releases are backward compatible within a minor version, so the API can keep calling the box while
it switches. The API must trust the new digest before the box switches to it; otherwise uploads are
refused in between.

1. Bump `src/version.ts` and `package.json`, build and push (step 7), and record the digest.
2. Add the digest to the API's list of published releases and deploy the API.
3. Admit the new digest on the key ring (step 4a). The change shows on every receipt.
4. Switch the VM in place, keeping its internal IP:

   ```sh
   gcloud compute instances add-metadata sealed-box-1 --project=alli-sealed --zone=us-central1-b \
     --metadata=tee-image-reference=us-docker.pkg.dev/alli-sealed/sealed-box/box@NEW_DIGEST
   gcloud compute instances stop sealed-box-1 --project=alli-sealed --zone=us-central1-b
   gcloud compute instances start sealed-box-1 --project=alli-sealed --zone=us-central1-b
   ```

   Use stop and start, not `reset`: Confidential Space treats a reset as a failed shutdown and
   counts it against the TPM's lockout limit.

5. Check `/v1/identity` (step 10): the new version and digest.
6. Remove the old digest's key-ring binding.

A restart makes new box keys, so uploads must be encrypted to the new drop key, and use counts start
again. Skill runs in progress carry on: their state is sealed under the provider's key, not the
box's, and stays valid until `SKILL_RUN_STATE_TTL_HOURS` after the run's first step.

The API reaches the box over VPC peering in both directions (step 8). Both peerings must show
`ACTIVE` in `gcloud compute networks peerings list`; with only one, calls time out.

### Sizing

A library change carries the base copy and the change (up to 96 MB on `/v1/seal`). Asks and skill
runs normally send `sealedRef` and send the full copy (about 35 MB for a full 20 MB library) only
when the box answers `{ needSealed: true }`. The box accepts up to 48 MB on `/v1/ask` when the body
carries `sealed`, 1 MB otherwise, and 8 MB on `/v1/skill/run`. A first seal of 5,000 entries makes
5,000 embedding calls and can take a few minutes.

### Releasing 0.3.0 (post-quantum: hybrid uploads and TLS)

0.3.0 adds a hybrid post-quantum drop key (P-256 and ML-KEM-768 together; version 2 envelopes)
and a TLS listener on port 8443 that accepts only TLS 1.3 with X25519MLKEM768. Its TLS key is
made inside the image and bound to the attestation, and Allspice's API pins it. The plain listener
on 8080 keeps running so nothing breaks while the API moves; `PLAIN_LISTENER=off` (a new tee-env
variable the launch policy allows) turns it off afterwards. Every 0.2 request keeps working.

Order: Allspice's API must trust the new digest, and run code that understands the new identity, before the
VM switches; the API moves to 8443 only after the box serves it.

```sh
# 1. src/version.ts is 0.3.0. Build and push, then record the digest (IMAGE_DIGEST_0_3_0).
docker buildx build --platform linux/amd64 \
  -t us-docker.pkg.dev/alli-sealed/sealed-box/box:0.3.0 --push .
docker buildx imagetools inspect us-docker.pkg.dev/alli-sealed/sealed-box/box:0.3.0
```

2. Add `IMAGE_DIGEST_0_3_0` to the API's `SEALED_BOX_RELEASES`, then deploy the API (the
   release that pins the TLS key and sends version 2 envelopes; it still speaks plain HTTP to the
   box until step 7).
3. Admit the new digest on the key ring (step 4a).
4. Open 8443 from the API, beside 8080:

```sh
gcloud compute firewall-rules update sealed-box-from-api --rules=tcp:8080,tcp:8443 \
  --project=alli-sealed
```

5. Switch the VM in place: `gcloud compute instances add-metadata` with the new
   `tee-image-reference`, then **stop and start** it (not `reset`). The IP stays.
6. Check `/v1/identity` from the API's server: `boxVersion` 0.3.0, the new `imageDigest`, and
   `dropKey.hybrid` and `tlsKey` present. Check the TLS listener from the API's VM:
   `echo | openssl s_client -connect BOX_INTERNAL_IP:8443 -groups X25519MLKEM768 -brief`
   (expect `Negotiated TLS1.3 group: X25519MLKEM768`; needs OpenSSL 3.5 or later, so run it in a
   `node:24` container if the VM's OpenSSL is older).
7. Move the API to TLS: `SEALED_BOX_URL=https://BOX_INTERNAL_IP:8443` in `/srv/alli/.env`, then
   `deploy.sh --redeploy`. Check a Provider page upload and an ask.
8. Close the plain port: `gcloud compute firewall-rules update sealed-box-from-api
   --rules=tcp:8443 --project=alli-sealed`. Then add `tee-env-PLAIN_LISTENER=off` to the VM's
   metadata at the next stop and start, so the box no longer listens on 8080 at all.
9. Remove the previous release's digest's key-ring binding.

A restart makes new keys, including the TLS key: The API notices the new key, reads `/v1/identity`
again, checks it against the attestation and pins the new key.

### Releasing 0.4.0 (post-quantum signatures)

0.4.0 signs every receipt twice, with Ed25519 as before and with ML-DSA-65 over the same bytes
(`mldsaSignature`), and lists the ML-DSA-65 receipt key in `/v1/identity` (`receiptKey.mldsa`),
bound to the attestation by a fifth nonce. The TLS listener's key and certificate are ML-DSA-65
instead of Ed25519 (the key exchange stays X25519MLKEM768 only). Caller tokens may carry a third
part, an ML-DSA-65 signature; with the new `CALLER_MLDSA_PUBLIC_KEY` (a tee-env variable the launch
policy allows) set, the box requires it. Every 0.3 request keeps working while that variable is
unset.

1. Allspice's API deploys first: code that reads the new identity and receipt fields and sends
   hybrid tokens to a 0.4.0 box, with `SEALED_BOX_CALLER_MLDSA_KEY` set (step 4c), and
   `IMAGE_DIGEST_0_4_0` added to its `SEALED_BOX_RELEASES` (so build step 2 first, then deploy).
   The API keeps sending Ed25519-only tokens while the box still reports 0.3.0.
2. Build and push, record the digest, and admit it on the key ring (step 4a):

   ```sh
   # src/version.ts is 0.4.0.
   docker buildx build --platform linux/amd64 \
     -t us-docker.pkg.dev/alli-sealed/sealed-box/box:0.4.0 --push .
   docker buildx imagetools inspect us-docker.pkg.dev/alli-sealed/sealed-box/box:0.4.0
   # IMAGE_DIGEST_0_4_0 is the digest it prints. Then the step 4a binding for that digest.
   ```

3. Switch the VM and give the box the API's ML-DSA public key, then stop and start it (not
   `reset`). The IP stays.

   ```sh
   gcloud compute instances add-metadata sealed-box-1 --project=alli-sealed --zone=us-central1-b \
     --metadata=tee-image-reference=us-docker.pkg.dev/alli-sealed/sealed-box/box@IMAGE_DIGEST_0_4_0
   gcloud compute instances add-metadata sealed-box-1 --project=alli-sealed --zone=us-central1-b \
     --metadata-from-file=tee-env-CALLER_MLDSA_PUBLIC_KEY=caller-mldsa.pub
   gcloud compute instances stop sealed-box-1 --project=alli-sealed --zone=us-central1-b
   gcloud compute instances start sealed-box-1 --project=alli-sealed --zone=us-central1-b
   ```

   `caller-mldsa.pub` holds the 2603-character public key from step 4c, on one line. To move to
   0.4.0 without requiring ML-DSA tokens yet, leave out the second command; add it at a later stop
   and start.

4. Check:
   - `/v1/identity` from the API's server: `boxVersion` 0.4.0, the new `imageDigest`,
     `receiptKey.mldsa` present and `tlsKey.alg` `"ML-DSA-65"`.
   - The box's boot log line shows `hybridTokens: true` when `CALLER_MLDSA_PUBLIC_KEY` is set.
   - The TLS listener, from the API's VM, with Node 24's own TLS:

     ```sh
     docker run --rm --network host node:24 node -e '
     const s = require("node:tls").connect({ host: "BOX_INTERNAL_IP", port: 8443,
       ecdhCurve: "X25519MLKEM768", rejectUnauthorized: false }, () => {
       console.log(s.getProtocol(), s.getEphemeralKeyInfo().name,
         s.getPeerX509Certificate().publicKey.asymmetricKeyType);
       s.end();
     });'
     # Expect: TLSv1.3 X25519MLKEM768 ml-dsa-65
     ```

   - A Provider page upload and an ask work, and the next receipt (the API's admin command
     `provider seal-receipts --force`) is kept as verified, with its `mldsaSignature`.
5. Remove the 0.3.0 digest's key-ring binding.
