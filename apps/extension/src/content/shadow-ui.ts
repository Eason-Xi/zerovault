import type { ContentPageContext, FormSubmissionDecision } from '../types/messages.js';
import type { DetectedAuthForm } from './detector.js';

const SHIELD_SVG = `<svg width="14" height="14" viewBox="0 0 128 128" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M64 16L102 31V62C102 87.5 85.5 106.5 64 113C42.5 106.5 26 87.5 26 62V31L64 16Z" fill="#2563EB"/><circle cx="64" cy="56" r="11" fill="#FFFFFF"/><path d="M59 65H69L71.5 85H56.5L59 65Z" fill="#FFFFFF"/></svg>`;

const SHADOW_STYLES = `
:host {
  all: initial;
}
*, *::before, *::after {
  box-sizing: border-box;
  font-family: Inter, -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Microsoft YaHei", sans-serif;
}
.zv-trigger {
  position: fixed;
  width: 22px;
  height: 22px;
  border-radius: 6px;
  border: 1px solid rgba(37, 99, 235, 0.28);
  background: #ffffff;
  box-shadow: 0 2px 8px rgba(15, 23, 42, 0.14);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  padding: 0;
  pointer-events: auto;
  transition: transform 0.12s ease, border-color 0.12s ease, background 0.12s ease;
}
.zv-trigger:hover {
  transform: scale(1.06);
  border-color: #2563eb;
  background: #eff6ff;
}
.zv-popover {
  position: fixed;
  width: 272px;
  background: #0f172a;
  color: #f8fafc;
  border: 1px solid #26334d;
  border-radius: 10px;
  box-shadow: 0 18px 40px rgba(2, 6, 23, 0.45);
  overflow: hidden;
  pointer-events: auto;
  z-index: 2147483647;
}
.zv-pop-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 9px 12px;
  border-bottom: 1px solid #1e293b;
  font-size: 12px;
  font-weight: 600;
  color: #cbd5e1;
}
.zv-pop-list {
  max-height: 210px;
  overflow-y: auto;
  padding: 4px;
}
.zv-pop-item {
  width: 100%;
  border: none;
  background: transparent;
  color: #f8fafc;
  text-align: left;
  padding: 8px 10px;
  border-radius: 7px;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.zv-pop-item:hover {
  background: rgba(59, 130, 246, 0.16);
}
.zv-pop-name {
  font-size: 13px;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.zv-pop-user {
  font-size: 11.5px;
  color: #94a3b8;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.zv-pop-empty {
  padding: 14px 12px;
  font-size: 12px;
  color: #94a3b8;
  line-height: 1.5;
}
.zv-banner {
  position: fixed;
  top: 16px;
  right: 16px;
  width: 344px;
  background: #0f172a;
  color: #f8fafc;
  border: 1px solid #26334d;
  border-radius: 12px;
  box-shadow: 0 20px 44px rgba(2, 6, 23, 0.48);
  padding: 14px;
  pointer-events: auto;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.zv-banner-head {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13.5px;
  font-weight: 600;
}
.zv-banner-desc {
  font-size: 12px;
  color: #cbd5e1;
  line-height: 1.5;
  word-break: break-all;
}
.zv-banner-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.zv-btn {
  border: 1px solid #334155;
  background: #1e293b;
  color: #f8fafc;
  border-radius: 7px;
  padding: 6px 10px;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}
.zv-btn:hover {
  background: #293548;
}
.zv-btn-primary {
  background: #2563eb;
  border-color: #2563eb;
  color: #ffffff;
}
.zv-btn-primary:hover {
  background: #1d4ed8;
}
.zv-toast {
  position: fixed;
  bottom: 18px;
  right: 18px;
  background: #0f172a;
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 9px;
  padding: 9px 14px;
  font-size: 12.5px;
  box-shadow: 0 12px 30px rgba(2, 6, 23, 0.4);
  pointer-events: auto;
}
`;

export interface ShadowUiCallbacks {
  onSelectCredential: (itemId: string, form: DetectedAuthForm) => Promise<void>;
  onSaveCredential: (params: {
    mode: 'create' | 'update';
    existingItemId?: string;
    username: string;
    password: string;
  }) => Promise<void>;
  onExcludeDomain: () => Promise<void>;
}

/**
 * 基于 Closed Shadow DOM 的完全样式隔离页面内联 UI 控制器
 *
 * - 内联触发微标：仅展示最小凭据摘要 { id, name, username }
 * - 保存/更新提示条：表单提交后由用户显式确认保存
 */
export class ZeroVaultShadowUi {
  private readonly callbacks: ShadowUiCallbacks;
  private host: HTMLDivElement | null = null;
  private shadow: ShadowRoot | null = null;
  private triggerLayer: HTMLDivElement | null = null;
  private popoverLayer: HTMLDivElement | null = null;
  private bannerLayer: HTMLDivElement | null = null;
  private toastLayer: HTMLDivElement | null = null;

  private activeEntries: Array<{
    input: HTMLInputElement;
    form: DetectedAuthForm;
    button: HTMLButtonElement;
  }> = [];
  private currentContext: ContentPageContext | null = null;
  private openForm: DetectedAuthForm | null = null;
  private openAnchor: HTMLInputElement | null = null;
  private popoverOpenedAt = 0;
  private bannerOpenedAt = 0;
  private toastTimer: ReturnType<typeof setTimeout> | null = null;

  private readonly handleReposition = () => {
    this.repositionTriggers();
    this.repositionPopover();
  };

  private readonly handleOutsideClick = (ev: MouseEvent) => {
    if (!this.openAnchor) return;
    const target = ev.target as Node | null;
    if (target && target === this.host) return;
    if (target && target === this.openAnchor) return;
    this.closePopover();
  };

  constructor(callbacks: ShadowUiCallbacks) {
    this.callbacks = callbacks;
  }

  private ensureMounted(): ShadowRoot | null {
    if (this.shadow && this.host?.isConnected) {
      return this.shadow;
    }
    const mountParent = document.documentElement || document.body;
    if (!mountParent) return null;

    const host = document.createElement('div');
    host.setAttribute('data-zv-overlay', 'true');
    host.style.cssText =
      'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';

    // 强制使用 Closed Shadow DOM 隔离样式并防止宿主脚本读取 DOM
    const shadow = host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = SHADOW_STYLES;

    const triggerLayer = document.createElement('div');
    const popoverLayer = document.createElement('div');
    const bannerLayer = document.createElement('div');
    const toastLayer = document.createElement('div');

    shadow.append(style, triggerLayer, popoverLayer, bannerLayer, toastLayer);
    mountParent.appendChild(host);

    this.host = host;
    this.shadow = shadow;
    this.triggerLayer = triggerLayer;
    this.popoverLayer = popoverLayer;
    this.bannerLayer = bannerLayer;
    this.toastLayer = toastLayer;

    window.addEventListener('scroll', this.handleReposition, true);
    window.addEventListener('resize', this.handleReposition, true);
    document.addEventListener('mousedown', this.handleOutsideClick, true);

    return shadow;
  }

  syncForms(forms: DetectedAuthForm[], ctx: ContentPageContext): void {
    this.currentContext = ctx;
    if (!ctx.enableInlineAutofill || ctx.excluded || !ctx.fillable || forms.length === 0) {
      this.clearTriggers();
      this.closePopover();
      return;
    }

    if (!this.ensureMounted() || !this.triggerLayer) {
      return;
    }

    this.triggerLayer.replaceChildren();
    this.activeEntries = [];

    const seenInputs = new Set<HTMLInputElement>();
    for (const form of forms) {
      const candidates = [form.usernameField, form.passwordField].filter(
        (f): f is HTMLInputElement => Boolean(f),
      );
      for (const input of candidates) {
        if (seenInputs.has(input)) continue;
        seenInputs.add(input);

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'zv-trigger';
        btn.title = 'ZeroVault 自动填充';
        btn.setAttribute('aria-label', 'ZeroVault 自动填充');
        btn.innerHTML = SHIELD_SVG;

        btn.addEventListener('click', (ev) => {
          if (ev.isTrusted === false) return;
          ev.preventDefault();
          ev.stopPropagation();
          if (this.openAnchor === input) {
            this.closePopover();
          } else {
            this.openPopoverFor(input, form);
          }
        });

        this.triggerLayer.appendChild(btn);
        this.activeEntries.push({ input, form, button: btn });
      }
    }

    this.repositionTriggers();
  }

  private repositionTriggers(): void {
    for (const entry of this.activeEntries) {
      if (!entry.input.isConnected) {
        entry.button.style.display = 'none';
        continue;
      }
      const rect = entry.input.getBoundingClientRect();
      if (
        rect.width < 36 ||
        rect.height < 18 ||
        rect.bottom < 0 ||
        rect.top > window.innerHeight
      ) {
        entry.button.style.display = 'none';
        continue;
      }
      entry.button.style.display = 'inline-flex';
      entry.button.style.left = `${Math.round(rect.right - 28)}px`;
      entry.button.style.top = `${Math.round(rect.top + (rect.height - 22) / 2)}px`;
    }
  }

  private openPopoverFor(anchor: HTMLInputElement, form: DetectedAuthForm): void {
    if (!this.ensureMounted() || !this.popoverLayer || !this.currentContext) {
      return;
    }
    this.openAnchor = anchor;
    this.openForm = form;
    this.popoverOpenedAt = Date.now();
    this.popoverLayer.replaceChildren();

    const pop = document.createElement('div');
    pop.className = 'zv-popover';

    const head = document.createElement('div');
    head.className = 'zv-pop-head';
    const title = document.createElement('span');
    title.textContent = this.currentContext.host
      ? `ZeroVault · ${this.currentContext.host}`
      : 'ZeroVault';
    head.appendChild(title);
    pop.appendChild(head);

    const ctx = this.currentContext;
    if (ctx.status === 'locked') {
      const empty = document.createElement('div');
      empty.className = 'zv-pop-empty';
      empty.textContent = 'ZeroVault 密码库已锁定，请点击浏览器工具栏图标解锁后填充。';
      pop.appendChild(empty);
    } else if (ctx.status === 'unauthenticated') {
      const empty = document.createElement('div');
      empty.className = 'zv-pop-empty';
      empty.textContent = '尚未登录 ZeroVault，请点击浏览器工具栏图标登录。';
      pop.appendChild(empty);
    } else if (ctx.matches.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'zv-pop-empty';
      empty.textContent = '当前站点暂无匹配的登录凭据，可在工具栏弹窗中快速新建。';
      pop.appendChild(empty);
    } else {
      const list = document.createElement('div');
      list.className = 'zv-pop-list';
      for (const item of ctx.matches) {
        const row = document.createElement('button');
        row.type = 'button';
        row.className = 'zv-pop-item';

        const nameEl = document.createElement('span');
        nameEl.className = 'zv-pop-name';
        nameEl.textContent = item.name;

        const userEl = document.createElement('span');
        userEl.className = 'zv-pop-user';
        userEl.textContent = item.username || '无用户名';

        row.append(nameEl, userEl);
        row.addEventListener('click', (ev) => {
          if (ev.isTrusted === false) return;
          if (Date.now() - this.popoverOpenedAt < 180) return;
          ev.preventDefault();
          ev.stopPropagation();
          const targetForm = this.openForm ?? form;
          this.closePopover();
          void this.callbacks.onSelectCredential(item.id, targetForm);
        });
        list.appendChild(row);
      }
      pop.appendChild(list);
    }

    this.popoverLayer.appendChild(pop);
    this.repositionPopover();
  }

  private repositionPopover(): void {
    if (!this.openAnchor || !this.popoverLayer?.firstElementChild) return;
    const pop = this.popoverLayer.firstElementChild as HTMLElement;
    const rect = this.openAnchor.getBoundingClientRect();
    const top = Math.min(window.innerHeight - 230, Math.max(8, rect.bottom + 6));
    const left = Math.min(window.innerWidth - 284, Math.max(8, rect.left));
    pop.style.top = `${Math.round(top)}px`;
    pop.style.left = `${Math.round(left)}px`;
  }

  closePopover(): void {
    this.openAnchor = null;
    this.openForm = null;
    this.popoverLayer?.replaceChildren();
  }

  showSavePrompt(
    decision: FormSubmissionDecision,
    credentials: { username: string; password: string },
  ): void {
    if (decision.action === 'none') return;
    if (!this.ensureMounted() || !this.bannerLayer) return;

    this.bannerOpenedAt = Date.now();
    this.bannerLayer.replaceChildren();
    const banner = document.createElement('div');
    banner.className = 'zv-banner';

    const head = document.createElement('div');
    head.className = 'zv-banner-head';
    head.innerHTML = SHIELD_SVG;
    const titleSpan = document.createElement('span');
    titleSpan.textContent =
      decision.action === 'update' ? '更新已保存的密码？' : '保存到 ZeroVault？';
    head.appendChild(titleSpan);

    const desc = document.createElement('div');
    desc.className = 'zv-banner-desc';
    desc.textContent =
      decision.action === 'update'
        ? `检测到「${decision.existingItemName ?? decision.host}」的密码已变更，是否加密更新至密码库？`
        : `站点 ${decision.host}${credentials.username ? `（账号：${credentials.username}）` : ''} 尚未记录，是否加密保存？`;

    const actions = document.createElement('div');
    actions.className = 'zv-banner-actions';

    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'zv-btn zv-btn-primary';
    saveBtn.textContent = decision.action === 'update' ? '更新现有密码' : '保存到 ZeroVault';
    saveBtn.addEventListener('click', (ev) => {
      if (ev.isTrusted === false) return;
      if (Date.now() - this.bannerOpenedAt < 180) return;
      this.bannerLayer?.replaceChildren();
      void this.callbacks.onSaveCredential({
        mode: decision.action === 'update' ? 'update' : 'create',
        existingItemId: decision.existingItemId,
        username: credentials.username,
        password: credentials.password,
      });
    });

    const ignoreBtn = document.createElement('button');
    ignoreBtn.type = 'button';
    ignoreBtn.className = 'zv-btn';
    ignoreBtn.textContent = '本次忽略';
    ignoreBtn.addEventListener('click', (ev) => {
      if (ev.isTrusted === false) return;
      this.bannerLayer?.replaceChildren();
    });

    const neverBtn = document.createElement('button');
    neverBtn.type = 'button';
    neverBtn.className = 'zv-btn';
    neverBtn.textContent = '此网站永不提示';
    neverBtn.addEventListener('click', (ev) => {
      if (ev.isTrusted === false) return;
      if (Date.now() - this.bannerOpenedAt < 180) return;
      this.bannerLayer?.replaceChildren();
      void this.callbacks.onExcludeDomain();
    });

    actions.append(saveBtn, ignoreBtn, neverBtn);
    banner.append(head, desc, actions);
    this.bannerLayer.appendChild(banner);
  }

  showToast(message: string): void {
    if (!this.ensureMounted() || !this.toastLayer) return;
    if (this.toastTimer) {
      clearTimeout(this.toastTimer);
    }
    this.toastLayer.replaceChildren();
    const toast = document.createElement('div');
    toast.className = 'zv-toast';
    toast.textContent = message;
    this.toastLayer.appendChild(toast);
    this.toastTimer = setTimeout(() => {
      this.toastLayer?.replaceChildren();
      this.toastTimer = null;
    }, 2600);
  }

  private clearTriggers(): void {
    this.activeEntries = [];
    this.triggerLayer?.replaceChildren();
  }

  destroy(): void {
    this.closePopover();
    this.clearTriggers();
    this.bannerLayer?.replaceChildren();
    this.toastLayer?.replaceChildren();
    window.removeEventListener('scroll', this.handleReposition, true);
    window.removeEventListener('resize', this.handleReposition, true);
    document.removeEventListener('mousedown', this.handleOutsideClick, true);
    this.host?.remove();
    this.host = null;
    this.shadow = null;
  }
}
