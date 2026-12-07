import type { Context, MiddlewareHandler } from 'hono';
import type { WorkerEnv } from '../config.js';
import { ApiError, SECURITY_HEADERS } from '../errors.js';

/** 全局单请求体最大字节上限（4 MiB，对齐 docs/API_SPEC.md §1） */
export const MAX_BODY_BYTES = 4 * 1024 * 1024;

/**
 * 为所有响应强制注入安全响应头（对齐 docs/API_SPEC.md §1）
 */
export const securityHeadersMiddleware: MiddlewareHandler<{ Bindings: WorkerEnv }> = async (
  c,
  next,
) => {
  await next();
  // WebSocket 101 升级响应头不可变，跳过修改
  if (c.res.status === 101) {
    return;
  }
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) c.res.headers.set(key, value);
};

/**
 * 基于 Content-Length 前置拒绝明显超限请求（流式读取阶段仍会再次硬限字节数防伪造/Chunked 绕过）
 */
export const bodySizeGuardMiddleware: MiddlewareHandler<{ Bindings: WorkerEnv }> = async (
  c,
  next,
) => {
  const contentLength = c.req.header('Content-Length');
  if (contentLength !== undefined) {
    const parsed = Number.parseInt(contentLength, 10);
    if (Number.isFinite(parsed) && parsed > MAX_BODY_BYTES) {
      throw ApiError.payloadTooLarge();
    }
  }
  await next();
};

/**
 * 有界流式读取并解析 JSON 请求体：
 * - 强制要求 `Content-Type` 包含 `application/json`
 * - 流式累计字节数，超过 `MAX_BODY_BYTES` 立即中止并抛出 `413 PAYLOAD_TOO_LARGE`（防止内存耗尽）
 * - JSON 语法或非对象根结构统一返回 `400 INVALID_JSON`
 */
export async function readJsonBody<T extends Record<string, unknown>>(
  c: Context<{ Bindings: WorkerEnv }>,
): Promise<T> {
  const contentType = c.req.header('Content-Type') ?? '';
  const mediaType = contentType.split(';', 1)[0]?.trim().toLowerCase();
  if (mediaType !== 'application/json' && !/^application\/[^/\s]+\+json$/.test(mediaType ?? '')) {
    throw ApiError.badRequest(
      'INVALID_CONTENT_TYPE',
      '请求头 Content-Type 必须为 application/json',
    );
  }

  const rawBody = c.req.raw.body;
  if (!rawBody) {
    throw ApiError.badRequest('INVALID_JSON', '请求体不能为空');
  }

  const reader = rawBody.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > MAX_BODY_BYTES) {
        await reader.cancel().catch(() => {});
        throw ApiError.payloadTooLarge();
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(combined));
  } catch {
    throw ApiError.badRequest('INVALID_JSON', '请求体 JSON 格式或字段不合法');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw ApiError.badRequest('INVALID_JSON', '请求体必须为 JSON 对象');
  }

  return parsed as T;
}
