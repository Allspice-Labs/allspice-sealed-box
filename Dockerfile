# The sealed box image. Google's attestation names this image by its digest, and provider keys
# open only for the digest(s) Allspice has published; see README.md, "Verifying".
#
# Base images are pinned by digest so a rebuild from the same source gives the same layers
# (`docker buildx imagetools inspect <image>` prints an image's current digest).

# ---- build: compile TypeScript (dev tools exist only in this stage) ----
FROM node:24-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS build
WORKDIR /box
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
COPY package.json pnpm-lock.yaml ./
RUN corepack enable && pnpm install --frozen-lockfile
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
COPY bin ./bin
RUN pnpm build

# ---- runtime: distroless Node 24, no shell, no package manager, non-root ----
FROM gcr.io/distroless/nodejs24-debian12:nonroot@sha256:14d42e2511532589a7c7e01a753667a74fcc96266e137e8125006b87b0c32d0a
WORKDIR /box
# The box has no runtime dependencies: only the compiled code and package.json (for "type").
COPY --from=build /box/package.json ./package.json
COPY --from=build /box/dist/src ./dist/src
USER nonroot

# Confidential Space launch policy (read by the launcher, enforced before the box starts):
#  - allow_env_override: the ONLY variables an operator may set (tee-env-*). It must list exactly
#    config.ts GCP_ENV_VARS; test/config.test.ts checks this.
#  - allow_cmd_override=false: the command below cannot be replaced, so the local/dev adapters
#    cannot be started in this image.
#  - log_redirect=always: logs go to Cloud Logging even on the production image; they hold only
#    ids, counts, codes and timings (src/log.ts).
LABEL "tee.launch_policy.allow_env_override"="CALLER_PUBLIC_KEY,CALLER_MLDSA_PUBLIC_KEY,PLAIN_LISTENER,WIP_PROVIDER_AUDIENCE,VERTEX_PROJECT,VERTEX_LOCATION,VERTEX_MODEL,VERTEX_EMBEDDING_MODEL,ASKS_PER_PROVIDER_PER_DAY,ASKS_PER_SPACE_PER_DAY,SKILL_RUNS_PER_PROVIDER_PER_DAY,SKILL_RUNS_PER_SPACE_PER_DAY,SKILL_RUN_STATE_TTL_HOURS"
LABEL "tee.launch_policy.allow_cmd_override"="false"
LABEL "tee.launch_policy.log_redirect"="always"

EXPOSE 8080 8443
CMD ["dist/src/main.js"]
