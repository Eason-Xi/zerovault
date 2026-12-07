import { ApiError } from '../../src/errors.js';
import type { WsServerSocketLike } from '../../src/routes/vault.js';
import { pushSyncInD1 } from '../../src/storage/d1.js';
import {
  MAX_WS_PER_USER,
  WS_CLOSE_CODE,
  type VaultHubNamespaceLike,
  type VaultHubRpc,
} from '../../src/types.js';

type MessageListener = (ev: { data: unknown }) => void;
type CloseListener = (ev: { code?: number; reason?: string }) => void;
type ErrorListener = (ev: unknown) => void;

/**
 * 双端互联内存 WebSocket（用于高保真测试首帧认证、广播与 Close 4001/4003/4008/4029）
 */
export class InMemoryWebSocket implements WsServerSocketLike {
  readyState = 1; // OPEN
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: MessageListener | null = null;
  onerror: ErrorListener | null = null;
  onclose: CloseListener | null = null;

  private peer: InMemoryWebSocket | null = null;
  private accepted = false;
  private queuedMessages: unknown[] = [];
  private queuedClose: { code: number; reason: string } | null = null;
  private readonly messageListeners = new Set<MessageListener>();
  private readonly closeListeners = new Set<CloseListener>();
  private readonly errorListeners = new Set<ErrorListener>();

  readonly receivedMessages: string[] = [];
  closedWith: { code: number; reason: string } | null = null;

  static createPair(): [InMemoryWebSocket, InMemoryWebSocket] {
    const a = new InMemoryWebSocket();
    const b = new InMemoryWebSocket();
    a.peer = b;
    b.peer = a;
    return [a, b];
  }

  accept(): void {
    if (this.accepted) return;
    this.accepted = true;
    const msgs = this.queuedMessages.splice(0);
    for (const data of msgs) {
      this.emitMessage(data);
    }
    if (this.queuedClose) {
      const c = this.queuedClose;
      this.queuedClose = null;
      this.emitClose(c.code, c.reason);
    }
  }

  send(data: string): void {
    if (this.readyState !== 1) {
      throw new Error('WebSocket is closed');
    }
    const target = this.peer;
    if (!target || target.readyState !== 1) return;
    queueMicrotask(() => {
      if (target.readyState !== 1) return;
      if (target.accepted || target.onmessage || target.messageListeners.size > 0) {
        target.emitMessage(data);
      } else {
        target.queuedMessages.push(data);
      }
    });
  }

  close(code = 1000, reason = ''): void {
    if (this.readyState >= 2) return;
    this.readyState = 3;
    this.closedWith = { code, reason };
    const target = this.peer;
    queueMicrotask(() => {
      this.emitClose(code, reason);
      if (target && target.readyState < 2) {
        target.readyState = 3;
        target.closedWith = { code, reason };
        if (target.accepted || target.onclose || target.closeListeners.size > 0) {
          target.emitClose(code, reason);
        } else {
          target.queuedClose = { code, reason };
        }
      }
    });
  }

  addEventListener(type: 'message', listener: MessageListener): void;
  addEventListener(type: 'close', listener: CloseListener): void;
  addEventListener(type: 'error', listener: ErrorListener): void;
  addEventListener(type: string, listener: (...args: never[]) => void): void {
    if (type === 'message') {
      this.messageListeners.add(listener as MessageListener);
    } else if (type === 'close') {
      this.closeListeners.add(listener as CloseListener);
    } else if (type === 'error') {
      this.errorListeners.add(listener as ErrorListener);
    }
  }

  private emitMessage(data: unknown): void {
    if (typeof data === 'string') {
      this.receivedMessages.push(data);
    }
    this.onmessage?.({ data });
    for (const fn of this.messageListeners) {
      fn({ data });
    }
  }

  private emitClose(code: number, reason: string): void {
    this.onclose?.({ code, reason });
    for (const fn of this.closeListeners) {
      fn({ code, reason });
    }
  }
}

export interface HubDisconnectEvent {
  userId: string;
  scope: 'device' | 'others' | 'all';
  deviceId?: string;
  code: number;
  reason: string;
}

export interface HubBroadcastEvent {
  userId: string;
  revision: number;
  sourceDeviceId?: string;
}

interface AttachedSocket {
  ws: InMemoryWebSocket;
  deviceId: string;
  exp: number;
}

/**
 * 按 user_id 分片的 VaultHub Durable Object 内存高保真模拟器
 */
export class MockVaultHub implements VaultHubRpc {
  private readonly userId: string;
  private readonly db: D1Database;
  private readonly onBroadcast: (ev: HubBroadcastEvent) => void;
  private readonly onDisconnect: (ev: HubDisconnectEvent) => void;
  private readonly sockets = new Set<AttachedSocket>();
  private writeTail: Promise<void> = Promise.resolve();

  constructor(
    userId: string,
    db: D1Database,
    onBroadcast: (ev: HubBroadcastEvent) => void,
    onDisconnect: (ev: HubDisconnectEvent) => void,
  ) {
    this.userId = userId;
    this.db = db;
    this.onBroadcast = onBroadcast;
    this.onDisconnect = onDisconnect;
  }

  get activeSocketCount(): number {
    return this.sockets.size;
  }

  async executeSerializedSync(
    ...[auth, changes]: Parameters<VaultHubRpc['executeSerializedSync']>
  ): ReturnType<VaultHubRpc['executeSerializedSync']> {
    const prev = this.writeTail;
    let release!: () => void;
    this.writeTail = new Promise<void>((resolve) => {
      release = resolve;
    });

    await prev;
    try {
      const outcome = await pushSyncInD1(this.db, auth.userId, changes, new Date().toISOString());
      if (outcome.accepted.length > 0) {
        await this.notifyVaultUpdated(outcome.new_revision, auth.deviceId);
      }
      return outcome;
    } catch (error) {
      if (!(error instanceof ApiError)) throw error;
      return { status: error.status, ...error.toEnvelope() };
    } finally {
      release();
    }
  }

  async notifyVaultUpdated(revision: number, sourceDeviceId?: string): Promise<void> {
    this.onBroadcast({ userId: this.userId, revision, sourceDeviceId });
    const text = JSON.stringify(
      sourceDeviceId
        ? { type: 'vault_updated', revision, source_device_id: sourceDeviceId }
        : { type: 'vault_updated', revision },
    );
    for (const entry of this.sockets) {
      if (entry.ws.readyState === 1) {
        entry.ws.send(text);
      }
    }
  }

  async disconnectDevice(
    deviceId: string,
    code: number = WS_CLOSE_CODE.SESSION_REVOKED,
    reason = 'session_revoked',
  ): Promise<void> {
    this.onDisconnect({ userId: this.userId, scope: 'device', deviceId, code, reason });
    for (const entry of [...this.sockets]) {
      if (entry.deviceId === deviceId) {
        this.sockets.delete(entry);
        entry.ws.close(code, reason);
      }
    }
  }

  async disconnectOtherDevices(
    keepDeviceId: string,
    code: number = WS_CLOSE_CODE.SESSION_REVOKED,
    reason = 'session_revoked',
  ): Promise<void> {
    this.onDisconnect({
      userId: this.userId,
      scope: 'others',
      deviceId: keepDeviceId,
      code,
      reason,
    });
    for (const entry of [...this.sockets]) {
      if (entry.deviceId !== keepDeviceId) {
        this.sockets.delete(entry);
        entry.ws.close(code, reason);
      }
    }
  }

  async disconnectAll(
    code: number = WS_CLOSE_CODE.SESSION_REVOKED,
    reason = 'session_revoked',
  ): Promise<void> {
    this.onDisconnect({ userId: this.userId, scope: 'all', code, reason });
    for (const entry of [...this.sockets]) {
      this.sockets.delete(entry);
      entry.ws.close(code, reason);
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== '/_internal/ws/connect') {
      return ApiError.notFound('NOT_FOUND', '内部端点不存在').toResponse();
    }

    const deviceId = request.headers.get('x-zv-device-id');
    const exp = Number.parseInt(request.headers.get('x-zv-exp') ?? '', 10);
    if (!deviceId || !Number.isFinite(exp)) {
      return ApiError.unauthorized('INVALID_TOKEN', '缺少内部鉴权头').toResponse();
    }

    if (this.sockets.size >= MAX_WS_PER_USER) {
      return ApiError.tooManyRequests(5, '当前账户活跃 WebSocket 连接数已达上限').toResponse();
    }

    const [client, server] = InMemoryWebSocket.createPair();
    server.accept();
    const attached: AttachedSocket = { ws: server, deviceId, exp };
    this.sockets.add(attached);
    server.addEventListener('close', () => {
      this.sockets.delete(attached);
    });

    // Bun 的标准 Response 构造函数只接受 200-599 状态码，用 Object.defineProperties 构造模拟 101 升级响应
    const fakeResponse = new Response(null, { status: 200 }) as Response & {
      webSocket: InMemoryWebSocket;
    };
    Object.defineProperty(fakeResponse, 'status', { value: 101 });
    Object.defineProperty(fakeResponse, 'webSocket', { value: client });
    return fakeResponse;
  }
}

export class MockVaultHubNamespace implements VaultHubNamespaceLike {
  private readonly db: D1Database;
  private readonly hubs = new Map<string, MockVaultHub>();
  readonly broadcasts: HubBroadcastEvent[] = [];
  readonly disconnects: HubDisconnectEvent[] = [];

  constructor(db: D1Database) {
    this.db = db;
  }

  getByName(name: string): MockVaultHub {
    let hub = this.hubs.get(name);
    if (!hub) {
      hub = new MockVaultHub(
        name,
        this.db,
        (ev) => this.broadcasts.push(ev),
        (ev) => this.disconnects.push(ev),
      );
      this.hubs.set(name, hub);
    }
    return hub;
  }
}
