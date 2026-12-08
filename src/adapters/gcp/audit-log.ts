/**
 * Reads who changed the rules around a provider's key, for receipts. Source: Cloud Logging Admin
 * Activity audit logs, which Google writes for every change to IAM policies and keys, which
 * cannot be turned off, and which are kept 400 days in the `_Required` bucket that no one (not
 * even the project owner) can edit or delete.
 *
 * Reported changes, since the given time:
 *  - anything done to the provider's key or its versions, or to the key ring (Cloud KMS),
 *  - any IAM policy change (SetIamPolicy) in the keys project or on its folders/organization,
 *  - any change to workload identity pools (the rule that admits only the attested image).
 *
 * Read with the VM's service account (it needs roles/logging.viewer on the keys project and its
 * parents, and resourcemanager.projects.get to find the parents). If anything fails, the receipt
 * says "couldNotCheck" rather than claiming "no changes".
 */
import { KEYS_PROJECT } from "../../config.ts";
import type { Egress } from "../../egress.ts";
import type { AuditLogReader, KeyRuleChange, KeyRuleChanges } from "../../ports.ts";
import { cachedToken, metadataAccessToken } from "./tokens.ts";

const MAX_PAGES = 20;

type Entry = {
  timestamp?: string;
  protoPayload?: {
    serviceName?: string;
    methodName?: string;
    resourceName?: string;
    authenticationInfo?: { principalEmail?: string; principalSubject?: string };
  };
};

export class GcpAuditLogReader implements AuditLogReader {
  private readonly egress: Egress;
  private readonly tokens: ReturnType<typeof cachedToken>;

  constructor(egress: Egress) {
    this.egress = egress;
    this.tokens = cachedToken(() => metadataAccessToken(egress));
  }

  private async post<T>(destination: "logging" | "crm", path: string, body: object): Promise<T> {
    const response = await this.egress(destination, path, {
      method: "POST",
      headers: {
        authorization: `Bearer ${await this.tokens.get()}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error(`${destination} ${response.status}`);
    return (await response.json()) as T;
  }

  /**
   * The keys project and its folders and organization, e.g. ["projects/alli-sealed-keys",
   * "folders/123", "organizations/456"]. Cloud Resource Manager v1 projects.getAncestry.
   * Reference: https://cloud.google.com/resource-manager/reference/rest/v1/projects/getAncestry
   */
  private async resourceNames(): Promise<string[]> {
    const answer = await this.post<{
      ancestor?: { resourceId?: { type?: string; id?: string } }[];
    }>("crm", `/v1/projects/${KEYS_PROJECT}:getAncestry`, {});
    const names = [`projects/${KEYS_PROJECT}`];
    for (const { resourceId } of answer.ancestor ?? []) {
      if (resourceId?.type === "folder" && /^\d+$/.test(resourceId.id ?? ""))
        names.push(`folders/${resourceId.id}`);
      if (resourceId?.type === "organization" && /^\d+$/.test(resourceId.id ?? ""))
        names.push(`organizations/${resourceId.id}`);
    }
    return names;
  }

  async keyRuleChanges(keyName: string, since: Date): Promise<KeyRuleChanges> {
    try {
      const keyRing = keyName.split("/cryptoKeys/")[0] ?? keyName;
      const filter = [
        'logName:"cloudaudit.googleapis.com%2Factivity"',
        `timestamp>="${since.toISOString()}"`,
        '(protoPayload.methodName:"SetIamPolicy" OR protoPayload.serviceName="cloudkms.googleapis.com" OR protoPayload.methodName:"WorkloadIdentityPool")',
      ].join(" AND ");
      const resourceNames = await this.resourceNames();
      const changes: KeyRuleChange[] = [];
      let pageToken: string | undefined;
      for (let page = 0; page < MAX_PAGES; page += 1) {
        const answer = await this.post<{ entries?: Entry[]; nextPageToken?: string }>(
          "logging",
          "/v2/entries:list",
          {
            resourceNames,
            filter,
            orderBy: "timestamp asc",
            pageSize: 1000,
            ...(pageToken ? { pageToken } : {}),
          },
        );
        for (const entry of answer.entries ?? []) {
          const p = entry.protoPayload ?? {};
          const resource = p.resourceName ?? "";
          const relevant =
            p.serviceName === "cloudkms.googleapis.com"
              ? resource === keyRing || resource === keyName || resource.startsWith(`${keyName}/`)
              : true;
          if (relevant)
            changes.push({
              time: entry.timestamp ?? "",
              method: p.methodName ?? "",
              principal:
                p.authenticationInfo?.principalEmail ??
                p.authenticationInfo?.principalSubject ??
                "",
              resource,
            });
        }
        pageToken = answer.nextPageToken;
        if (!pageToken) return { ok: true, changes };
      }
      return { ok: false }; // Too many entries to read in full: say so rather than truncate.
    } catch {
      return { ok: false };
    }
  }
}
