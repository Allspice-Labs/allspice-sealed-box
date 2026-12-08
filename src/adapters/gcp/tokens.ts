/**
 * Access tokens. There are two, on purpose, and they are not interchangeable:
 *
 *  1. The VM's own service account, from the metadata server. Allspice controls this account.
 *     It may call Vertex AI and read audit logs. It has NO role on any provider key.
 *  2. A federated token, made from the Confidential Space attestation token (Google's signed
 *     statement of which image is running, on which kind of machine). Google's Security Token
 *     Service swaps it for an access token in the workload identity pool, whose rule admits only
 *     the attested box image. Provider keys trust only this identity, so only the attested box
 *     can use them. Used for Cloud KMS and nothing else (src/adapters/gcp/kms.ts).
 */
import { readFile } from "node:fs/promises";
import type { Egress } from "../../egress.ts";

export type AccessToken = { token: string; expiresInSeconds: number };

/** Caches a token until five minutes before it expires; one fetch at a time. */
export function cachedToken(fetchToken: () => Promise<AccessToken>, now: () => number = Date.now) {
  let current: { token: string; refreshAt: number } | undefined;
  let pending: Promise<string> | undefined;
  return {
    async get(): Promise<string> {
      if (current && now() < current.refreshAt) return current.token;
      pending ??= fetchToken()
        .then(({ token, expiresInSeconds }) => {
          current = { token, refreshAt: now() + Math.max(0, expiresInSeconds - 300) * 1000 };
          return token;
        })
        .finally(() => {
          pending = undefined;
        });
      return pending;
    },
    reset(): void {
      current = undefined;
    },
  };
}

/** Token 1: the VM service account's token, from the metadata server. */
export async function metadataAccessToken(egress: Egress): Promise<AccessToken> {
  const response = await egress(
    "metadata",
    "/computeMetadata/v1/instance/service-accounts/default/token",
    { headers: { "metadata-flavor": "Google" } },
  );
  if (!response.ok) throw new Error(`metadata token ${response.status}`);
  const body = (await response.json()) as { access_token?: string; expires_in?: number };
  if (!body.access_token) throw new Error("metadata token missing");
  return { token: body.access_token, expiresInSeconds: body.expires_in ?? 300 };
}

/**
 * Where the Confidential Space launcher writes the default attestation token (audience
 * https://sts.googleapis.com) for the workload, refreshed by the launcher about hourly.
 * Defined in the launcher source: github.com/google/go-tpm-tools, launcher/launcherfile
 * (ContainerRuntimeMountPath + AttestationVerifierTokenFilename).
 */
export const ATTESTATION_TOKEN_PATH = "/run/container_launcher/attestation_verifier_claims_token";

export async function readAttestationToken(path = ATTESTATION_TOKEN_PATH): Promise<string> {
  const token = (await readFile(path, "utf8")).trim();
  if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token))
    throw new Error("bad attestation token");
  return token;
}

/**
 * Token 2: swap the attestation token for a federated access token at Google's STS.
 * Request shape from https://docs.cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token
 * (JSON body, camelCase fields). `audience` is the workload identity pool provider,
 * `//iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
 * The token is used directly on the key (direct resource access, which the Confidential Space
 * docs recommend), not to impersonate a service account.
 */
export async function federatedAccessToken(
  egress: Egress,
  wipProviderAudience: string,
  readToken: () => Promise<string> = () => readAttestationToken(),
): Promise<AccessToken> {
  const response = await egress("sts", "/v1/token", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      grantType: "urn:ietf:params:oauth:grant-type:token-exchange",
      audience: wipProviderAudience,
      scope: "https://www.googleapis.com/auth/cloud-platform",
      requestedTokenType: "urn:ietf:params:oauth:token-type:access_token",
      subjectTokenType: "urn:ietf:params:oauth:token-type:jwt",
      subjectToken: await readToken(),
    }),
  });
  if (!response.ok) throw new Error(`sts ${response.status}`);
  const body = (await response.json()) as { access_token?: string; expires_in?: number };
  if (!body.access_token) throw new Error("sts token missing");
  return { token: body.access_token, expiresInSeconds: body.expires_in ?? 300 };
}
