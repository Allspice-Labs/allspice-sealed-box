/** Local mode has no attestation: identity shows `attestation: null` and `imageDigest: null`. */
import type { Attestor } from "../../ports.ts";

export class LocalAttestor implements Attestor {
  async token(): Promise<string | null> {
    return null;
  }

  async imageDigest(): Promise<string | null> {
    return null;
  }
}
