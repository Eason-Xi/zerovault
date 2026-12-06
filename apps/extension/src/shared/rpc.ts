import type {
  BackgroundRequestMessage,
  ExtensionMessageResultMap,
  RpcResponse,
} from '../types/messages.js';

export class ExtensionRpcError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ExtensionRpcError';
    this.code = code;
  }
}

/**
 * 统一向 Background Service Worker 发送强类型消息并解包响应
 */
export async function sendExtensionMessage<M extends BackgroundRequestMessage>(
  message: M,
): Promise<ExtensionMessageResultMap[M['type']]> {
  const resp = (await chrome.runtime.sendMessage<M, RpcResponse<ExtensionMessageResultMap[M['type']]>>(
    message,
  )) as RpcResponse<ExtensionMessageResultMap[M['type']]> | undefined;

  if (!resp) {
    throw new ExtensionRpcError('NO_RESPONSE', '扩展后台服务暂未响应，请重试');
  }
  if (!resp.ok) {
    throw new ExtensionRpcError(resp.code, resp.error);
  }
  return resp.data;
}
