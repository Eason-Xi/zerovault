/* eslint-disable @typescript-eslint/no-explicit-any */
/**
 * 浏览器扩展 Manifest V3 运行时最小精准类型声明
 * 兼顾 Chrome / Edge / Brave 与 Firefox WebExtensions
 */
declare namespace chrome {
  namespace runtime {
    interface MessageSender {
      id?: string;
      url?: string;
      origin?: string;
      frameId?: number;
      tab?: chrome.tabs.Tab;
      documentId?: string;
    }

    interface InstalledDetails {
      reason: 'install' | 'update' | 'chrome_update' | 'shared_module_update';
      previousVersion?: string;
    }

    interface LastError {
      message?: string;
    }

    interface ContextFilter {
      contextTypes?: string[];
      documentUrls?: string[];
    }

    interface ExtensionContext {
      contextType: string;
      documentUrl?: string;
    }

    const id: string;
    const lastError: LastError | undefined;

    function getURL(path: string): string;
    function openOptionsPage(): Promise<void>;
    function sendMessage<M = unknown, R = unknown>(message: M): Promise<R>;
    const getContexts:
      | ((filter: ContextFilter) => Promise<ExtensionContext[]>)
      | undefined;

    const onMessage: {
      addListener(
        callback: (
          message: any,
          sender: MessageSender,
          sendResponse: (response?: any) => void,
        ) => boolean | void,
      ): void;
      removeListener(
        callback: (
          message: any,
          sender: MessageSender,
          sendResponse: (response?: any) => void,
        ) => boolean | void,
      ): void;
    };

    const onInstalled: {
      addListener(callback: (details: InstalledDetails) => void): void;
    };

    const onStartup: {
      addListener(callback: () => void): void;
    };
  }

  namespace storage {
    type StorageKeys = string | string[] | Record<string, unknown> | null;

    interface StorageArea {
      get(keys?: StorageKeys): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(keys: string | string[]): Promise<void>;
      clear(): Promise<void>;
    }

    type AccessLevel = 'TRUSTED_CONTEXTS' | 'TRUSTED_AND_UNTRUSTED_CONTEXTS';

    interface SessionStorageArea extends StorageArea {
      setAccessLevel?(options: { accessLevel: AccessLevel }): Promise<void>;
    }

    const local: StorageArea;
    const session: SessionStorageArea;
  }

  namespace alarms {
    interface Alarm {
      name: string;
      scheduledTime: number;
      periodInMinutes?: number;
    }

    interface AlarmCreateInfo {
      when?: number;
      delayInMinutes?: number;
      periodInMinutes?: number;
    }

    function create(name: string, alarmInfo: AlarmCreateInfo): Promise<void> | void;
    function clear(name: string): Promise<boolean>;
    function get(name: string): Promise<Alarm | undefined>;

    const onAlarm: {
      addListener(callback: (alarm: Alarm) => void): void;
    };
  }

  namespace tabs {
    interface Tab {
      id?: number;
      index: number;
      windowId: number;
      active: boolean;
      url?: string;
      pendingUrl?: string;
      title?: string;
      favIconUrl?: string;
    }

    interface QueryInfo {
      active?: boolean;
      currentWindow?: boolean;
      lastFocusedWindow?: boolean;
      windowId?: number;
    }

    interface ActiveInfo {
      tabId: number;
      windowId: number;
    }

    interface TabChangeInfo {
      status?: string;
      url?: string;
      title?: string;
    }

    interface SendMessageOptions {
      frameId?: number;
      documentId?: string;
    }

    function query(queryInfo: QueryInfo): Promise<Tab[]>;
    function get(tabId: number): Promise<Tab>;
    function sendMessage<M = unknown, R = unknown>(
      tabId: number,
      message: M,
      options?: SendMessageOptions,
    ): Promise<R>;

    const onActivated: {
      addListener(callback: (activeInfo: ActiveInfo) => void): void;
    };

    const onUpdated: {
      addListener(
        callback: (tabId: number, changeInfo: TabChangeInfo, tab: Tab) => void,
      ): void;
    };
  }

  namespace action {
    function setBadgeText(details: { text: string; tabId?: number }): Promise<void>;
    function setBadgeBackgroundColor(details: {
      color: string | [number, number, number, number];
      tabId?: number;
    }): Promise<void>;
    const setBadgeTextColor:
      | ((details: {
          color: string | [number, number, number, number];
          tabId?: number;
        }) => Promise<void>)
      | undefined;
    function setTitle(details: { title: string; tabId?: number }): Promise<void>;
  }

  namespace contextMenus {
    type ContextType =
      | 'all'
      | 'page'
      | 'frame'
      | 'selection'
      | 'link'
      | 'editable'
      | 'image'
      | 'video'
      | 'audio';

    interface CreateProperties {
      id?: string;
      parentId?: string;
      title?: string;
      type?: 'normal' | 'checkbox' | 'radio' | 'separator';
      contexts?: ContextType[];
      enabled?: boolean;
      visible?: boolean;
    }

    interface OnClickData {
      menuItemId: string | number;
      parentMenuItemId?: string | number;
      editable?: boolean;
      frameId?: number;
      frameUrl?: string;
      pageUrl?: string;
      selectionText?: string;
    }

    function create(createProperties: CreateProperties, callback?: () => void): void;
    function removeAll(callback?: () => void): Promise<void> | void;

    const onClicked: {
      addListener(callback: (info: OnClickData, tab?: chrome.tabs.Tab) => void): void;
    };
  }

  namespace commands {
    const onCommand: {
      addListener(callback: (command: string, tab?: chrome.tabs.Tab) => void): void;
    };
  }

  namespace offscreen {
    type Reason = 'CLIPBOARD' | 'DOM_PARSER' | 'DOM_SCRAPING' | 'WORKERS';

    interface CreateParameters {
      url: string;
      reasons: Reason[];
      justification: string;
    }

    function createDocument(parameters: CreateParameters): Promise<void>;
    function closeDocument(): Promise<void>;
    const hasDocument: (() => Promise<boolean>) | undefined;
  }
}
