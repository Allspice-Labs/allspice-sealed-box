/**
 * Production entry point: the image's only command (the Dockerfile does not allow it to be
 * overridden). It builds the Google Cloud adapters and nothing else; the local adapters used in
 * development cannot be selected here, by environment or otherwise.
 */
import { GcpAttestor } from "./adapters/gcp/attestor.ts";
import { GcpAuditLogReader } from "./adapters/gcp/audit-log.ts";
import { GcpKeyService } from "./adapters/gcp/kms.ts";
import { VertexModel } from "./adapters/gcp/vertex.ts";
import { gcpConfigFromEnv } from "./config.ts";
import { importCallerMldsaPublicKey, importCallerPublicKey } from "./crypto/caller-token.ts";
import { makeEgress } from "./egress.ts";
import { installCrashGuards, runBox } from "./run.ts";

installCrashGuards();
const config = gcpConfigFromEnv();
const egress = makeEgress();
await runBox(
  {
    adapters: {
      keys: new GcpKeyService(egress, config.wipProviderAudience),
      attestor: new GcpAttestor(),
      model: new VertexModel(egress, config.vertex),
      auditLog: new GcpAuditLogReader(egress),
    },
    callerPublicKey: await importCallerPublicKey(config.callerPublicKey),
    callerMldsaPublicKey: config.callerMldsaPublicKey
      ? await importCallerMldsaPublicKey(config.callerMldsaPublicKey)
      : null,
    limits: config.limits,
    skillRunStateTtlHours: config.skillRunStateTtlHours,
  },
  "gcp",
  config.plainListener,
);
