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

/** WebSocket 服务端主动断开 Close Code 约定（对齐 docs/API_SPEC.md） */
export const WS_CLOSE_CODE = {
  AUTH_ERROR_OR_EXPIRED: 4001,
  SESSION_REVOKED: 4003,
  AUTH_TIMEOUT: 4008,
  RATE_LIMITED: 4029,
} as const;

/** 服务端全量错误码与中文友好提示映射 */
export const API_ERROR_MESSAGES_ZH: Record<string, string> = {
  INVALID_EMAIL: '邮箱格式不合法，请检查后重试',
  INVALID_KDF_PARAMS: '密钥派生（KDF）参数不符合安全策略',
  INVALID_KDF_SALT: '密钥盐值（kdf_salt）格式或长度无效',
  INVALID_VERIFIER: '认证凭证格式无效',
  INVALID_ENVELOPE: '加密信封格式无效或已损坏',
  ENVELOPE_TOO_LARGE: '单条记录加密体积超过 256 KiB 上限',
  INVALID_REVISION: '同步修订号参数无效',
  BATCH_TOO_LARGE: '单次同步提交的记录数超过 1000 条上限',
  SCOPE_MISMATCH: '记录作用域不匹配，禁止变更既有的 record_scope',
  INVALID_JSON: '请求体 JSON 格式或字段不合法',
  INVALID_QUERY: '请求 URL 查询参数格式或取值范围无效',
  INVALID_PATH: '请求路径参数格式无效',
  INVALID_CONTENT_TYPE: '请求头 Content-Type 必须为 application/json',
  REQUEST_ERROR: '请求格式不合法',
  QUERY_TOKEN_FORBIDDEN: '禁止在 WebSocket URL 查询参数中传递令牌',
  MISSING_TOKEN: '缺少访问令牌，请先登录',
  INVALID_AUTH_HEADER: '认证请求头格式无效',
  INVALID_TOKEN: '访问令牌无效或已过期',
  DEVICE_NOT_FOUND: '当前设备会话不存在或已被移除',
  SESSION_REVOKED: '当前设备会话已被撤销，请重新登录',
  USER_NOT_FOUND: '账户不存在或已注销',
  INVALID_CREDENTIALS: '邮箱或主密码无效，请检查后重试',
  INVALID_RECOVERY_CREDENTIALS: '邮箱或恢复码无效，请检查后重试',
  INVALID_REFRESH_TOKEN: '刷新令牌无效或已过期，请重新登录',
  REFRESH_TOKEN_REUSED: '检测到刷新令牌重放异常，该设备会话已被安全吊销',
  INVALID_REGISTRATION_CODE: '注册邀请码缺失或无效',
  REGISTRATION_DISABLED: '当前服务端已关闭新用户注册',
  ORIGIN_NOT_ALLOWED: '当前来源（Origin）未被服务端允许访问',
  NOT_FOUND: '请求的资源或接口不存在',
  METHOD_NOT_ALLOWED: '请求方法不被该接口支持',
  EMAIL_OR_USER_EXISTS: '该邮箱或账户已被注册',
  PAYLOAD_TOO_LARGE: '请求体大小超过 4 MiB 上限',
  RATE_LIMITED: '请求过于频繁或连接数已达上限',
  INTERNAL_ERROR: '服务端内部错误，请稍后重试',
  SERVER_BUSY: '服务端认证并发繁忙',
  SYNC_PAGINATION_LIMIT: '单次增量同步分页次数超过安全上限，已中止拉取',
  SYNC_PAGINATION_STALLED: '同步分页游标异常未推进，已中止拉取',
  INSECURE_HTTP_FORBIDDEN: '安全策略禁止通过明文 HTTP 连接远程服务器，请使用 HTTPS 地址',
  INVALID_SERVER_URL: '服务端地址格式或协议不合法',
};

const FORCE_ZH_OVERRIDE_CODES = new Set<string>([
  'INVALID_CREDENTIALS',
  'INVALID_RECOVERY_CREDENTIALS',
  'INVALID_EMAIL',
  'INVALID_KDF_PARAMS',
  'INVALID_KDF_SALT',
]);

export function formatErrorMessage(err: unknown): string {
  if (err instanceof ZvApiError) {
    let baseMessage = err.message;
    const mapped = API_ERROR_MESSAGES_ZH[err.code];
    if (mapped) {
      if (FORCE_ZH_OVERRIDE_CODES.has(err.code) || !/[\u4e00-\u9fff]/.test(baseMessage)) {
        baseMessage = mapped;
      }
    } else if (!baseMessage || !/[\u4e00-\u9fff]/.test(baseMessage)) {
      baseMessage = `服务端请求失败（${err.code}）`;
    }

    if (
      (err.code === 'RATE_LIMITED' || err.code === 'SERVER_BUSY') &&
      err.retryAfterSeconds
    ) {
      return `${baseMessage}（请 ${err.retryAfterSeconds} 秒后重试）`;
    }
    return baseMessage;
  }
  if (err instanceof ZvCryptoError) {
    return err.message;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return String(err);
}
