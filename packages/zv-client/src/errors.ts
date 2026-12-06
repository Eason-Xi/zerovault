/** 密码学与 WASM 层错误 */
export class ZvCryptoError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ZvCryptoError';
    this.code = code;
  }
}

/** HTTP / WebSocket 服务端 API 错误 */
export class ZvApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds?: number;

  constructor(
    status: number,
    code: string,
    message: string,
    retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = 'ZvApiError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

/** 需要强制终止当前设备会话的错误码 */
export const FATAL_SESSION_ERROR_CODES = new Set<string>([
  'SESSION_REVOKED',
  'DEVICE_NOT_FOUND',
  'REFRESH_TOKEN_REUSED',
  'INVALID_REFRESH_TOKEN',
  'USER_NOT_FOUND',
]);

/** 可触发单飞 Refresh Token 轮换的 Access Token 失效码 */
export const TOKEN_EXPIRED_ERROR_CODES = new Set<string>([
  'INVALID_TOKEN',
  'MISSING_TOKEN',
  'INVALID_AUTH_HEADER',
]);

export function formatErrorMessage(err: unknown): string {
  if (err instanceof ZvApiError) {
    if (err.code === 'RATE_LIMITED' && err.retryAfterSeconds) {
      return `${err.message}（请 ${err.retryAfterSeconds} 秒后重试）`;
    }
    return err.message;
  }
  if (err instanceof ZvCryptoError) {
    return err.message;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return String(err);
}
