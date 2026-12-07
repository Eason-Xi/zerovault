import type { ContentfulStatusCode } from 'hono/utils/http-status';

export const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
} as const;

/**
 * ZeroVault 统一 HTTP API 错误响应体（与 docs/API_SPEC.md 严格对齐）
 */
export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
  };
}

/**
 * 统一业务与安全错误类型：所有非 2xx 均经由该类型转换为标准 JSON 响应
 */
export class ApiError extends Error {
  readonly status: ContentfulStatusCode;
  readonly code: string;
  readonly retryAfterSecs?: number;

  constructor(
    status: ContentfulStatusCode,
    code: string,
    message: string,
    retryAfterSecs?: number,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.retryAfterSecs = retryAfterSecs;
  }

  static badRequest(code: string, message: string): ApiError {
    return new ApiError(400, code, message);
  }

  static unauthorized(code: string, message: string): ApiError {
    return new ApiError(401, code, message);
  }

  static forbidden(code: string, message: string): ApiError {
    return new ApiError(403, code, message);
  }

  static notFound(code: string, message: string): ApiError {
    return new ApiError(404, code, message);
  }

  static methodNotAllowed(message = '不支持的 HTTP 请求方法'): ApiError {
    return new ApiError(405, 'METHOD_NOT_ALLOWED', message);
  }

  static conflict(code: string, message: string): ApiError {
    return new ApiError(409, code, message);
  }

  static payloadTooLarge(message = '请求体大小超过 4 MiB 上限'): ApiError {
    return new ApiError(413, 'PAYLOAD_TOO_LARGE', message);
  }

  static tooManyRequests(retryAfterSecs: number, message: string): ApiError {
    return new ApiError(429, 'RATE_LIMITED', message, Math.max(1, Math.ceil(retryAfterSecs)));
  }

  static serviceUnavailable(code: string, message: string, retryAfterSecs = 2): ApiError {
    return new ApiError(503, code, message, retryAfterSecs);
  }

  static internal(logContext?: unknown): ApiError {
    if (logContext !== undefined) {
      // 仅输出结构化错误日志，绝不向客户端泄露内部堆栈或敏感信息
      console.error(
        JSON.stringify({
          level: 'error',
          event: 'internal_server_error',
        }),
      );
    }
    return new ApiError(500, 'INTERNAL_ERROR', '服务器内部错误，请稍后重试');
  }

  toEnvelope(): ApiErrorEnvelope {
    return {
      error: {
        code: this.code,
        message: this.message,
      },
    };
  }

  toResponse(extraHeaders?: Record<string, string>): Response {
    const headers = new Headers({
      ...SECURITY_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
    });
    if (this.retryAfterSecs !== undefined) {
      headers.set('Retry-After', String(this.retryAfterSecs));
    }
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        headers.set(k, v);
      }
    }
    return new Response(JSON.stringify(this.toEnvelope()), {
      status: this.status,
      headers,
    });
  }
}
