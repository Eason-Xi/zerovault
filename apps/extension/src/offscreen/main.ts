import {
  constantTimeEqualHex,
  isValidSha256Hex,
  sha256Hex,
} from '../shared/clipboard-crypto.js';
import type {
  OffscreenClipboardCommand,
  OffscreenClipboardResponse,
} from '../types/messages.js';

let scheduledTimer: ReturnType<typeof setTimeout> | null = null;

function getBridgeTextarea(): HTMLTextAreaElement {
  let el = document.getElementById('zv-clipboard-bridge') as HTMLTextAreaElement | null;
  if (!el) {
    el = document.createElement('textarea');
    el.id = 'zv-clipboard-bridge';
    el.setAttribute('aria-hidden', 'true');
    document.body.appendChild(el);
  }
  return el;
}

async function writeClipboardText(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Offscreen 文档通常未获取系统焦点，回退至受权 execCommand('copy')
    }
  }

  const area = getBridgeTextarea();
  try {
    // 空字符串在部分浏览器中无法被 execCommand('copy') 选区覆写，改写空白后立即清空 textarea
    area.value = text === '' ? ' ' : text;
    area.focus();
    area.select();
    const ok = document.execCommand('copy');
    return ok;
  } catch {
    return false;
  } finally {
    area.value = '';
  }
}

async function readClipboardText(): Promise<string | null> {
  if (navigator.clipboard?.readText) {
    try {
      return await navigator.clipboard.readText();
    } catch {
      // 无焦点时回退至受权 execCommand('paste')
    }
  }

  const area = getBridgeTextarea();
  try {
    area.value = '';
    area.focus();
    const ok = document.execCommand('paste');
    if (!ok) {
      return null;
    }
    return area.value;
  } catch {
    return null;
  } finally {
    area.value = '';
  }
}

async function clearClipboardIfDigestMatches(
  expectedDigestHex: string,
): Promise<{ cleared: boolean; matched: boolean; unreadable?: boolean }> {
  if (!isValidSha256Hex(expectedDigestHex)) {
    return { cleared: false, matched: false };
  }
  const current = await readClipboardText();
  if (current === null) {
    return { cleared: false, matched: false, unreadable: true };
  }
  const currentDigest = await sha256Hex(current);
  const matched = constantTimeEqualHex(currentDigest, expectedDigestHex);
  if (!matched) {
    // 剪贴板已变更（用户复制了其他内容），绝不误清
    return { cleared: false, matched: false };
  }
  const cleared = await writeClipboardText('');
  return { cleared, matched: true };
}

function cancelTimer(): void {
  if (scheduledTimer !== null) {
    clearTimeout(scheduledTimer);
    scheduledTimer = null;
  }
}

chrome.runtime.onMessage.addListener((raw: unknown, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) {
    return;
  }
  if (!raw || typeof raw !== 'object' || (raw as { target?: unknown }).target !== 'zv-offscreen') {
    return;
  }

  const cmd = raw as OffscreenClipboardCommand;

  if (cmd.type === 'OFFSCREEN_WRITE_CLIPBOARD') {
    void writeClipboardText(cmd.text).then((written) => {
      sendResponse({ ok: true, written } satisfies OffscreenClipboardResponse);
    });
    return true;
  }

  if (cmd.type === 'OFFSCREEN_CLEAR_CLIPBOARD_IF_MATCH') {
    cancelTimer();
    void clearClipboardIfDigestMatches(cmd.expectedDigestHex).then((result) => {
      sendResponse({
        ok: true,
        cleared: result.cleared,
        matched: result.matched,
        unreadable: result.unreadable,
      } satisfies OffscreenClipboardResponse);
    });
    return true;
  }

  if (cmd.type === 'OFFSCREEN_SCHEDULE_CLIPBOARD_CLEAR') {
    cancelTimer();
    const delayMs = Math.max(50, Math.trunc(cmd.delayMs));
    const expectedDigestHex = cmd.expectedDigestHex;
    scheduledTimer = setTimeout(() => {
      scheduledTimer = null;
      void clearClipboardIfDigestMatches(expectedDigestHex).then((res) => {
        void chrome.runtime
          .sendMessage({
            type: 'EXT_OFFSCREEN_CLIPBOARD_CLEARED',
            digestHex: expectedDigestHex,
            cleared: res.cleared,
            matched: res.matched,
          })
          .catch(() => {});
      });
    }, delayMs);
    sendResponse({ ok: true } satisfies OffscreenClipboardResponse);
    return;
  }

  if (cmd.type === 'OFFSCREEN_CANCEL_CLIPBOARD_CLEAR') {
    cancelTimer();
    sendResponse({ ok: true } satisfies OffscreenClipboardResponse);
  }
});
