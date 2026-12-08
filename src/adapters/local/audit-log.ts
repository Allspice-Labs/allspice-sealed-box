/** Fake audit log for development and tests: returns the changes it was given, or fails. */
import type { AuditLogReader, KeyRuleChange, KeyRuleChanges } from "../../ports.ts";

export class LocalAuditLogReader implements AuditLogReader {
  private readonly changes: KeyRuleChange[] | "fail";

  constructor(changes: KeyRuleChange[] | "fail" = []) {
    this.changes = changes;
  }

  async keyRuleChanges(_keyName: string, since: Date): Promise<KeyRuleChanges> {
    if (this.changes === "fail") return { ok: false };
    return { ok: true, changes: this.changes.filter((change) => new Date(change.time) >= since) };
  }
}
