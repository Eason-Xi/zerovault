import { sendExtensionMessage } from '../shared/rpc.js';
import type {
  BackgroundToContentCommand,
  ContentPageContext,
  FillCredentialPayload,
} from '../types/messages.js';
import { type DetectedAuthForm, detectAuthForms } from './detector.js';
import { fillAuthForm, fillGeneratedPassword } from './filler.js';
import { ZeroVaultShadowUi } from './shadow-ui.js';

function isTopHttpContext(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return false;
  }
  if (window.top !== window.self) {
    return false;
  }
  const proto = window.location?.protocol?.toLowerCase();
  return proto === 'http:' || proto === 'https:';
}

function bootContentScript(): void {
  if (!isTopHttpContext()) {
    return;
  }

  let detectedForms: DetectedAuthForm[] = [];
  let lastTwoStepUsername = '';
  let lastNotifiedKey = '';
  let scanTimer: ReturnType<typeof setTimeout> | null = null;
  let lastPromptForm: DetectedAuthForm | null = null;
  let copyClearTimer: ReturnType<typeof setTimeout> | null = null;

  const ui = new ZeroVaultShadowUi({
    onSelectCredential: async (itemId, form) => {
      try {
        const payload = await sendExtensionMessage({
          type: 'CS_REQUEST_FILL_CREDENTIAL',
          itemId,
        });
        if (payload.expectedOrigin && window.location.origin !== payload.expectedOrigin) {
          ui.showToast('页面来源已变更，已取消自动填充');
          return;
        }
        fillAuthForm(form, payload);
        lastPromptForm = form;
      } catch (err) {
        ui.showToast(err instanceof Error ? err.message : '自动填充失败');
      }
    },
    onSaveCredential: async (params) => {
      try {
        await sendExtensionMessage({
          type: 'CS_COMMIT_SAVE_CREDENTIAL',
          mode: params.mode,
          existingItemId: params.existingItemId,
          username: params.username,
          password: params.password,
        });
        ui.showToast(
          params.mode === 'update' ? '已加密更新密码至 ZeroVault' : '已加密保存至 ZeroVault',
        );
        await refreshFormsAndContext();
      } catch (err) {
        ui.showToast(err instanceof Error ? err.message : '保存失败');
      }
    },
    onExcludeDomain: async () => {
      try {
        await sendExtensionMessage({ type: 'CS_ADD_EXCLUDED_DOMAIN' });
        ui.showToast('已将该网站加入排除列表');
        await refreshFormsAndContext();
      } catch (err) {
        ui.showToast(err instanceof Error ? err.message : '操作失败');
      }
    },
  });

  async function refreshFormsAndContext(): Promise<void> {
    detectedForms = detectAuthForms(document);
    if (detectedForms.length === 0) {
      ui.syncForms([], {
        status: 'locked',
        excluded: false,
        enableInlineAutofill: false,
        enableSavePrompt: false,
        host: '',
        fillable: false,
        matches: [],
      });
      return;
    }

    try {
      const ctx: ContentPageContext = await sendExtensionMessage({
        type: 'CS_GET_PAGE_CONTEXT',
      });
      ui.syncForms(detectedForms, ctx);
    } catch {
      // 忽略扩展重载等瞬时连接错误
    }
  }

  function scheduleScan(): void {
    if (scanTimer) {
      clearTimeout(scanTimer);
    }
    scanTimer = setTimeout(() => {
      scanTimer = null;
      void refreshFormsAndContext();
    }, 200);
  }

  function captureTwoStepUsername(): void {
    for (const form of detectedForms) {
      const val = form.usernameField?.value.trim();
      if (val) {
        lastTwoStepUsername = val;
      }
    }
  }

  async function inspectAndNotifySubmission(targetForm?: DetectedAuthForm): Promise<void> {
    captureTwoStepUsername();
    const candidates = targetForm ? [targetForm] : detectedForms;
    for (const form of candidates) {
      const pw = (form.newPasswordField?.value || form.passwordField?.value || '').trim();
      if (!pw) continue;

      const user =
        form.usernameField?.value.trim() || lastTwoStepUsername || '';
      const dedupKey = `${user}\0${pw}`;
      if (dedupKey === lastNotifiedKey) continue;
      lastNotifiedKey = dedupKey;

      try {
        const decision = await sendExtensionMessage({
          type: 'CS_NOTIFY_FORM_SUBMITTED',
          username: user,
          password: pw,
        });
        if (decision.action !== 'none') {
          ui.showSavePrompt(decision, { username: user, password: pw });
        }
      } catch {
        // 忽略后台未解锁或瞬时断连
      }
      break;
    }
  }

  function pickTargetFormForFill(): DetectedAuthForm | null {
    if (lastPromptForm && lastPromptForm.container.isConnected) {
      return lastPromptForm;
    }
    const active = document.activeElement;
    if (active) {
      const byFocus = detectedForms.find((f) =>
        f.allFields.includes(active as HTMLInputElement),
      );
      if (byFocus) return byFocus;
    }
    return (
      detectedForms.find((f) => Boolean(f.passwordField || f.usernameField)) ??
      detectedForms[0] ??
      null
    );
  }

  // 监听输入框变化以便保留两步登录第 1 步输入的用户名
  document.addEventListener(
    'input',
    (ev) => {
      const target = ev.target;
      if (target instanceof HTMLInputElement) {
        for (const form of detectedForms) {
          if (form.usernameField === target && target.value.trim()) {
            lastTwoStepUsername = target.value.trim();
          }
        }
      }
    },
    true,
  );

  document.addEventListener(
    'submit',
    (ev) => {
      if ('isTrusted' in ev && ev.isTrusted === false) return;
      const formEl = ev.target;
      const matched = detectedForms.find((f) => f.container === formEl);
      void inspectAndNotifySubmission(matched);
    },
    true,
  );

  document.addEventListener(
    'click',
    (ev) => {
      if ('isTrusted' in ev && ev.isTrusted === false) return;
      const target = ev.target as Element | null;
      if (!target) return;
      const btn = target.closest('button, input[type="submit"], [role="button"]');
      if (!btn) return;
      captureTwoStepUsername();
      const matched = detectedForms.find((f) => f.container.contains(btn));
      if (matched) {
        setTimeout(() => {
          void inspectAndNotifySubmission(matched);
        }, 60);
      }
    },
    true,
  );

  document.addEventListener(
    'keydown',
    (ev) => {
      if ('isTrusted' in ev && ev.isTrusted === false) return;
      if (ev.key !== 'Enter') return;
      const active = document.activeElement;
      if (!(active instanceof HTMLInputElement)) return;
      captureTwoStepUsername();
      const matched = detectedForms.find((f) => f.allFields.includes(active));
      if (matched && (matched.passwordField || matched.newPasswordField)) {
        setTimeout(() => {
          void inspectAndNotifySubmission(matched);
        }, 60);
      }
    },
    true,
  );

  const observer = new MutationObserver(() => {
    scheduleScan();
  });
  if (document.body || document.documentElement) {
    observer.observe(document.body || document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['type', 'hidden', 'disabled', 'readonly', 'style', 'class'],
    });
  }

  chrome.runtime.onMessage.addListener((rawCmd: unknown, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) return;
    if (!rawCmd || typeof rawCmd !== 'object' || !('type' in rawCmd)) return;

    const cmd = rawCmd as BackgroundToContentCommand;
    detectedForms = detectAuthForms(document);

    if (cmd.type === 'BG_CMD_FILL_CREDENTIAL') {
      const payload = cmd.payload as FillCredentialPayload;
      if (payload.expectedOrigin && window.location.origin !== payload.expectedOrigin) {
        ui.showToast('页面来源已变更，已取消自动填充');
        return;
      }
      const form = pickTargetFormForFill();
      if (!form) {
        ui.showToast('当前页面未检测到可填充的登录表单');
        return;
      }
      const outcome = fillAuthForm(form, payload);
      if (outcome.filledUsername || outcome.filledPassword || outcome.filledOtp) {
        lastPromptForm = form;
        ui.closePopover();
      }
      return;
    }

    if (cmd.type === 'BG_CMD_FILL_GENERATED_PASSWORD') {
      const filled = fillGeneratedPassword(
        detectedForms,
        document.activeElement,
        cmd.password,
      );
      ui.showToast(filled ? '已填入生成的强密码' : '未找到可填入密码的输入框');
      return;
    }

    if (cmd.type === 'BG_CMD_COPY_TEXT') {
      if (navigator.clipboard?.writeText) {
        void navigator.clipboard
          .writeText(cmd.text)
          .then(() => {
            ui.showToast(`已复制${cmd.label}`);
            if (copyClearTimer) {
              clearTimeout(copyClearTimer);
              copyClearTimer = null;
            }
            if (cmd.clearSeconds && cmd.clearSeconds > 0) {
              copyClearTimer = setTimeout(() => {
                copyClearTimer = null;
                void navigator.clipboard?.writeText('').catch(() => {});
              }, cmd.clearSeconds * 1000);
            }
          })
          .catch(() => ui.showToast('复制失败，请手动在弹窗中生成'));
      }
      return;
    }

    if (cmd.type === 'BG_CMD_CLEAR_CLIPBOARD') {
      if (copyClearTimer) {
        clearTimeout(copyClearTimer);
        copyClearTimer = null;
      }
      if (navigator.clipboard?.writeText) {
        void navigator.clipboard
          .writeText('')
          .then(() => sendResponse?.({ cleared: true }))
          .catch(() => sendResponse?.({ cleared: false }));
        return true;
      }
      sendResponse?.({ cleared: false });
      return;
    }

    if (cmd.type === 'BG_CMD_STATE_CHANGED') {
      void refreshFormsAndContext();
    }
  });

  void refreshFormsAndContext();
}

bootContentScript();
