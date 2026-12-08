/**
 * Every outbound call the box makes goes through `egress`, and this is the complete list of
 * places it can reach. Hosts are fixed strings in code; nothing from a request or environment
 * variable can add one.
 *
 *  - vertex     Vertex AI, the language model. The ONLY destination that receives provider
 *               content: inside prompts (answers, skill-run steps) and inside embedding
 *               requests (library entries at seal time). Answers and embeddings use the same
 *               host, built from a validated location.
 *  - kms        Cloud KMS. Receives data keys to wrap/unwrap, never content.
 *  - sts        Google's Security Token Service: swaps the attestation token for an access token.
 *  - logging    Cloud Logging, read-only: Admin Activity audit logs for receipts.
 *  - crm        Cloud Resource Manager, read-only: the keys project's folders/organization.
 *  - metadata   The VM's metadata server: an access token for Vertex and log reading.
 * The attestation socket (src/adapters/gcp/attestor.ts) is a local Unix socket, not a host.
 */

export type Destination = "vertex" | "kms" | "sts" | "logging" | "crm" | "metadata";

export function vertexHost(location: string): string {
  if (!/^(global|[a-z]{2,12}-[a-z]{2,12}[0-9]{1,2})$/.test(location))
    throw new Error("bad location");
  return location === "global"
    ? "aiplatform.googleapis.com"
    : `${location}-aiplatform.googleapis.com`;
}

const FIXED_HOSTS: Record<Exclude<Destination, "vertex">, string> = {
  kms: "cloudkms.googleapis.com",
  sts: "sts.googleapis.com",
  logging: "logging.googleapis.com",
  crm: "cloudresourcemanager.googleapis.com",
  metadata: "metadata.google.internal",
};

export type Fetch = typeof fetch;

export type Egress = (
  destination: Destination,
  path: string,
  init: RequestInit,
  options?: { vertexLocation?: string },
) => Promise<Response>;

/**
 * Builds the URL from the fixed host and a path that must start with "/" and contain no
 * "@", "\\" or "//", so it cannot change the host. The metadata server is plain http on the VM's
 * link-local network; everything else is https.
 */
export function makeEgress(fetchImpl: Fetch = (input, init) => fetch(input, init)): Egress {
  return (destination, path, init, options = {}) => {
    if (!path.startsWith("/") || /[@\\]|\/\//.test(path)) throw new Error("bad egress path");
    const host =
      destination === "vertex"
        ? vertexHost(options.vertexLocation ?? "")
        : FIXED_HOSTS[destination];
    const scheme = destination === "metadata" ? "http" : "https";
    const url = new URL(`${scheme}://${host}${path}`);
    if (url.host !== host) throw new Error("bad egress host");
    return fetchImpl(url, { ...init, redirect: "error", signal: AbortSignal.timeout(30_000) });
  };
}
