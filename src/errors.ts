/**
 * Every failure the box reports has a fixed code. Responses and logs carry the code only. The
 * optional `cause` is kept in memory for debugging in local mode and is never logged or returned,
 * because error messages from parsers and libraries can quote the content that caused them.
 */

export const ERROR_CODES = {
  bad_json: 400,
  bad_request: 400,
  bad_shape: 400,
  body_too_large: 413,
  not_found: 404,
  method_not_allowed: 405,
  unauthorized: 401,
  token_expired: 401,
  wrong_purpose: 403,
  wrong_provider: 403,
  wrong_item: 403,
  wrong_key: 400,
  drop_key_changed: 409,
  cannot_open: 422,
  key_unavailable: 502,
  model_unavailable: 502,
  attestation_unavailable: 502,
  not_implemented: 501,
  internal: 500,
} as const;

export type ErrorCode = keyof typeof ERROR_CODES;

export class BoxError extends Error {
  readonly code: ErrorCode;
  readonly status: number;

  constructor(code: ErrorCode, options?: { cause?: unknown }) {
    // The message is the code itself, so even a stray `String(error)` shows nothing more.
    super(code, options);
    this.code = code;
    this.status = ERROR_CODES[code];
  }
}

export function errorCode(error: unknown): ErrorCode {
  return error instanceof BoxError ? error.code : "internal";
}
