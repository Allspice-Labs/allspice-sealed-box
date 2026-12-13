/**
 * Everything the production image can be told from outside, and the things it cannot.
 *
 * The production image reads exactly the environment variables in `GCP_ENV_VARS`, and the
 * Dockerfile's `tee.launch_policy.allow_env_override` label lists exactly the same names (a test
 * checks this). Confidential Space refuses to start the image with any other variable set from
 * outside. Each value is checked against a strict pattern, so none of them can point content at
 * a different place: the model host (for generation and embeddings alike) is built in code from
 * a validated location, and the keys
 * project, key location and key ring are constants below.
 */
import { BoxError } from "./errors.ts";

/**
 * Where providers' keys live. Fixed in code so the image cannot be told to seal content under a
 * key in a project with looser rules: a provider's key is always
 * `projects/alli-sealed-keys/locations/us-central1/keyRings/providers/cryptoKeys/<providerId>`.
 * Changing these needs a new image, which has a new digest that the keys' IAM rule would not
 * accept until Allspice changes the rule, and that change shows on every receipt.
 */
export const KEYS_PROJECT = "alli-sealed-keys";
export const KEY_LOCATION = "us-central1";
export const KEY_RING = "providers";

/** Provider ids double as Cloud KMS key ids, so they follow the key id rules (≤63 chars). */
export const PROVIDER_ID = /^[a-z0-9][a-z0-9_-]{0,62}$/;

export function providerKeyName(providerId: string): string {
  if (!PROVIDER_ID.test(providerId)) throw new BoxError("bad_request");
  return `projects/${KEYS_PROJECT}/locations/${KEY_LOCATION}/keyRings/${KEY_RING}/cryptoKeys/${providerId}`;
}

/** The variables the production image reads; the Dockerfile label must list exactly these. */
export const GCP_ENV_VARS = [
  "CALLER_PUBLIC_KEY",
  // 0.4.0: optional; when set, caller tokens must carry a valid ML-DSA-65 signature as well.
  "CALLER_MLDSA_PUBLIC_KEY",
  "WIP_PROVIDER_AUDIENCE",
  "VERTEX_PROJECT",
  "VERTEX_LOCATION",
  "VERTEX_MODEL",
  "VERTEX_EMBEDDING_MODEL",
  "ASKS_PER_PROVIDER_PER_DAY",
  "ASKS_PER_SPACE_PER_DAY",
  "SKILL_RUNS_PER_PROVIDER_PER_DAY",
  "SKILL_RUNS_PER_SPACE_PER_DAY",
  "SKILL_RUN_STATE_TTL_HOURS",
  // 0.3.0: "off" stops the plain listener on 8080 once Allspice's API uses the TLS one (8443).
  "PLAIN_LISTENER",
] as const;
export type GcpEnvVar = (typeof GCP_ENV_VARS)[number];

const PATTERNS: Record<GcpEnvVar, RegExp> = {
  // Raw Ed25519 public key of Allspice's API, base64url (32 bytes = 43 characters).
  CALLER_PUBLIC_KEY: /^[A-Za-z0-9_-]{43}$/,
  // Raw ML-DSA-65 public key of Allspice's API, base64url (1952 bytes = 2603 characters).
  CALLER_MLDSA_PUBLIC_KEY: /^[A-Za-z0-9_-]{2603}$/,
  WIP_PROVIDER_AUDIENCE:
    /^\/\/iam\.googleapis\.com\/projects\/[0-9]{1,20}\/locations\/global\/workloadIdentityPools\/[a-z0-9-]{4,32}\/providers\/[a-z0-9-]{4,32}$/,
  VERTEX_PROJECT: /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/,
  VERTEX_LOCATION: /^(global|[a-z]{2,12}-[a-z]{2,12}[0-9]{1,2})$/,
  VERTEX_MODEL: /^[a-z0-9][a-z0-9.-]{0,62}$/,
  VERTEX_EMBEDDING_MODEL: /^[a-z0-9][a-z0-9.-]{0,62}$/,
  ASKS_PER_PROVIDER_PER_DAY: /^[0-9]{1,7}$/,
  ASKS_PER_SPACE_PER_DAY: /^[0-9]{1,7}$/,
  SKILL_RUNS_PER_PROVIDER_PER_DAY: /^[0-9]{1,7}$/,
  SKILL_RUNS_PER_SPACE_PER_DAY: /^[0-9]{1,7}$/,
  SKILL_RUN_STATE_TTL_HOURS: /^[1-9][0-9]{0,2}$/,
  PLAIN_LISTENER: /^(on|off)$/,
};

const DEFAULTS: Partial<Record<GcpEnvVar, string>> = {
  VERTEX_LOCATION: "global",
  VERTEX_MODEL: "gemini-4-hydrogen",
  VERTEX_EMBEDDING_MODEL: "gemini-embedding-001",
  ASKS_PER_PROVIDER_PER_DAY: "2000",
  ASKS_PER_SPACE_PER_DAY: "100",
  SKILL_RUNS_PER_PROVIDER_PER_DAY: "5000",
  SKILL_RUNS_PER_SPACE_PER_DAY: "200",
  SKILL_RUN_STATE_TTL_HOURS: "168",
  PLAIN_LISTENER: "on",
};

/**
 * How long a skill run's state can be resumed, from the run's first step (never extended): long
 * enough for a person to approve a tool call days later. Default 7 days, at most 30.
 */
export const DEFAULT_SKILL_RUN_STATE_TTL_HOURS = 168;
export const MAX_SKILL_RUN_STATE_TTL_HOURS = 720;

/** Daily ceilings (UTC days). A skill run counts once, however many steps it takes. */
export type Limits = {
  asksPerProviderPerDay: number;
  asksPerSpacePerDay: number;
  skillRunsPerProviderPerDay: number;
  skillRunsPerSpacePerDay: number;
};

export type GcpConfig = {
  callerPublicKey: string;
  /** 0.4.0: null when unset (caller tokens are then checked with Ed25519 alone, as before). */
  callerMldsaPublicKey: string | null;
  wipProviderAudience: string;
  vertex: { project: string; location: string; model: string; embeddingModel: string };
  limits: Limits;
  skillRunStateTtlHours: number;
  /** 0.3.0: whether the plain HTTP listener (8080) runs beside the TLS one (8443). */
  plainListener: boolean;
};

/** Reads one variable through the allowlist; any name outside GCP_ENV_VARS cannot be read. */
function read(env: Record<string, string | undefined>, name: GcpEnvVar): string {
  const value = env[name]?.trim() || DEFAULTS[name];
  if (value === undefined) throw new Error(`${name} is required`);
  // The value is not echoed: the error names the variable only.
  if (!PATTERNS[name].test(value)) throw new Error(`${name} is not in the expected format`);
  return value;
}

/** Like `read`, for a variable with no default: null when it is unset or empty. */
function readOptional(env: Record<string, string | undefined>, name: GcpEnvVar): string | null {
  return env[name]?.trim() ? read(env, name) : null;
}

export function gcpConfigFromEnv(env: Record<string, string | undefined> = process.env): GcpConfig {
  return {
    callerPublicKey: read(env, "CALLER_PUBLIC_KEY"),
    callerMldsaPublicKey: readOptional(env, "CALLER_MLDSA_PUBLIC_KEY"),
    wipProviderAudience: read(env, "WIP_PROVIDER_AUDIENCE"),
    vertex: {
      project: read(env, "VERTEX_PROJECT"),
      location: read(env, "VERTEX_LOCATION"),
      model: read(env, "VERTEX_MODEL"),
      embeddingModel: read(env, "VERTEX_EMBEDDING_MODEL"),
    },
    limits: {
      asksPerProviderPerDay: Number(read(env, "ASKS_PER_PROVIDER_PER_DAY")),
      asksPerSpacePerDay: Number(read(env, "ASKS_PER_SPACE_PER_DAY")),
      skillRunsPerProviderPerDay: Number(read(env, "SKILL_RUNS_PER_PROVIDER_PER_DAY")),
      skillRunsPerSpacePerDay: Number(read(env, "SKILL_RUNS_PER_SPACE_PER_DAY")),
    },
    skillRunStateTtlHours: stateTtlHours(read(env, "SKILL_RUN_STATE_TTL_HOURS")),
    plainListener: read(env, "PLAIN_LISTENER") === "on",
  };
}

function stateTtlHours(value: string): number {
  const hours = Number(value);
  if (hours < 1 || hours > MAX_SKILL_RUN_STATE_TTL_HOURS)
    throw new Error("SKILL_RUN_STATE_TTL_HOURS is not in the expected range (1 to 720)");
  return hours;
}

export const DEFAULT_LIMITS: Limits = {
  asksPerProviderPerDay: 2000,
  asksPerSpacePerDay: 100,
  skillRunsPerProviderPerDay: 5000,
  skillRunsPerSpacePerDay: 200,
};
