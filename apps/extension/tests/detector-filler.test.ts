import { describe, expect, test } from 'bun:test';
import {
  classifyInputField,
  detectAuthForms,
  isFillableInput,
} from '../src/content/detector.js';
import {
  fillAuthForm,
  fillAuthFormForOrigin,
  setNativeInputValue,
} from '../src/content/filler.js';

interface MockInputConfig {
  tagName?: string;
  type?: string;
  name?: string;
  id?: string;
  autocomplete?: string;
  placeholder?: string;
  ariaLabel?: string;
  disabled?: boolean;
  readOnly?: boolean;
  hidden?: boolean;
  display?: string;
  visibility?: string;
  width?: number;
  height?: number;
  form?: MockElement | null;
}

class MockElement {
  tagName: string;
  children: MockElement[] = [];
  parentElement: MockElement | null = null;
  attrs = new Map<string, string>();
  textContent = '';
  ownerDocument: { defaultView: null } = { defaultView: null };

  constructor(tagName: string) {
    this.tagName = tagName.toUpperCase();
  }

  appendChild(child: MockElement): MockElement {
    child.parentElement = this;
    this.children.push(child);
    return child;
  }

  setAttribute(k: string, v: string): void {
    this.attrs.set(k.toLowerCase(), v);
  }

  getAttribute(k: string): string | null {
    return this.attrs.get(k.toLowerCase()) ?? null;
  }

  querySelectorAll(selector: string): MockElement[] {
    const tags = selector
      .split(',')
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean);
    const results: MockElement[] = [];
    const walk = (node: MockElement) => {
      for (const ch of node.children) {
        const matches = tags.some((t) => {
          if (t === 'INPUT') return ch.tagName === 'INPUT';
          if (t === 'BUTTON') return ch.tagName === 'BUTTON';
          if (t === 'INPUT[TYPE="SUBMIT"]') {
            return ch.tagName === 'INPUT' && ch.getAttribute('type') === 'submit';
          }
          if (t === 'INPUT[TYPE="BUTTON"]') {
            return ch.tagName === 'INPUT' && ch.getAttribute('type') === 'button';
          }
          if (t === '[ROLE="BUTTON"]') {
            return ch.getAttribute('role') === 'button';
          }
          return ch.tagName === t;
        });
        if (matches) results.push(ch);
        walk(ch);
      }
    };
    walk(this);
    return results;
  }
}

class MockInput extends MockElement {
  type: string;
  disabled: boolean;
  readOnly: boolean;
  hidden: boolean;
  form: MockElement | null;
  private _value = '';
  _style: { display: string; visibility: string };
  _rect: { width: number; height: number };
  _events: string[] = [];
  _valueTracker?: { setValue: (v: string) => void; tracked?: string };

  constructor(cfg: MockInputConfig) {
    super(cfg.tagName ?? 'INPUT');
    this.type = cfg.type ?? 'text';
    this.disabled = Boolean(cfg.disabled);
    this.readOnly = Boolean(cfg.readOnly);
    this.hidden = Boolean(cfg.hidden);
    this.form = cfg.form ?? null;
    this._style = {
      display: cfg.display ?? 'block',
      visibility: cfg.visibility ?? 'visible',
    };
    this._rect = {
      width: cfg.width ?? 220,
      height: cfg.height ?? 36,
    };
    if (cfg.type) this.setAttribute('type', cfg.type);
    if (cfg.name) this.setAttribute('name', cfg.name);
    if (cfg.id) this.setAttribute('id', cfg.id);
    if (cfg.autocomplete) this.setAttribute('autocomplete', cfg.autocomplete);
    if (cfg.placeholder) this.setAttribute('placeholder', cfg.placeholder);
    if (cfg.ariaLabel) this.setAttribute('aria-label', cfg.ariaLabel);
  }

  get value(): string {
    return this._value;
  }

  set value(v: string) {
    this._value = v;
  }

  getBoundingClientRect() {
    return this._rect;
  }

  dispatchEvent(ev: { type: string }): boolean {
    this._events.push(ev.type);
    return true;
  }
}

function makeFillOpts() {
  return {
    getComputedStyleFn: (el: Element) =>
      (el as unknown as MockInput)._style ?? { display: 'block', visibility: 'visible' },
    getRectFn: (el: Element) =>
      (el as unknown as MockInput)._rect ?? { width: 220, height: 36 },
  };
}

function makeMockDocument(root: MockElement): Document {
  return {
    body: root as unknown as HTMLElement,
    documentElement: root as unknown as HTMLElement,
    querySelectorAll: (sel: string) =>
      root.querySelectorAll(sel) as unknown as NodeListOf<Element>,
  } as unknown as Document;
}

describe('表单识别与安全填充逻辑', () => {
  test('跳过 disabled / readonly / hidden / display:none / visibility:hidden / 0x0 输入框', () => {
    const opts = makeFillOpts();
    expect(isFillableInput(new MockInput({ type: 'text', disabled: true }) as unknown as Element, opts)).toBe(false);
    expect(isFillableInput(new MockInput({ type: 'password', readOnly: true }) as unknown as Element, opts)).toBe(false);
    expect(isFillableInput(new MockInput({ type: 'hidden', name: 'password' }) as unknown as Element, opts)).toBe(false);
    expect(isFillableInput(new MockInput({ type: 'text', hidden: true }) as unknown as Element, opts)).toBe(false);
    expect(isFillableInput(new MockInput({ type: 'password', display: 'none' }) as unknown as Element, opts)).toBe(false);
    expect(isFillableInput(new MockInput({ type: 'password', visibility: 'hidden' }) as unknown as Element, opts)).toBe(false);
    expect(isFillableInput(new MockInput({ type: 'password', width: 0, height: 0 }) as unknown as Element, opts)).toBe(false);

    const visible = new MockInput({ type: 'password', name: 'password' });
    expect(isFillableInput(visible as unknown as Element, opts)).toBe(true);
  });

  test('准确识别传统 <form>、无 <form> SPA、两步登录与 TOTP 输入框', () => {
    const opts = makeFillOpts();

    // 1. 传统 <form>
    const root1 = new MockElement('BODY');
    const formEl = root1.appendChild(new MockElement('FORM'));
    const u1 = new MockInput({ type: 'email', name: 'email', form: formEl });
    const p1 = new MockInput({ type: 'password', name: 'password', form: formEl });
    const honeypot = new MockInput({ type: 'password', name: 'trap', width: 0, height: 0, form: formEl });
    formEl.appendChild(u1);
    formEl.appendChild(p1);
    formEl.appendChild(honeypot);

    const forms1 = detectAuthForms(makeMockDocument(root1), opts);
    expect(forms1).toHaveLength(1);
    expect(forms1[0]?.usernameField).toBe(u1 as unknown as HTMLInputElement);
    expect(forms1[0]?.passwordField).toBe(p1 as unknown as HTMLInputElement);

    // 2. 无 <form> SPA 登录卡片
    const root2 = new MockElement('BODY');
    const card = root2.appendChild(new MockElement('DIV'));
    const u2 = new MockInput({ type: 'text', placeholder: '请输入用户名或邮箱' });
    const p2 = new MockInput({ type: 'password', autocomplete: 'current-password' });
    const btn = new MockElement('BUTTON');
    btn.textContent = '登录';
    card.appendChild(u2);
    card.appendChild(p2);
    card.appendChild(btn);

    const forms2 = detectAuthForms(makeMockDocument(root2), opts);
    expect(forms2).toHaveLength(1);
    expect(forms2[0]?.usernameField).toBe(u2 as unknown as HTMLInputElement);
    expect(forms2[0]?.passwordField).toBe(p2 as unknown as HTMLInputElement);

    // 3. 两步登录（Step 1 仅用户名）+ TOTP 页面
    const root3 = new MockElement('BODY');
    const step1 = root3.appendChild(new MockElement('DIV'));
    const uStep1 = new MockInput({ type: 'email', autocomplete: 'username' });
    const nextBtn = new MockElement('BUTTON');
    nextBtn.textContent = '下一步';
    step1.appendChild(uStep1);
    step1.appendChild(nextBtn);
    const detectedStep1 = detectAuthForms(makeMockDocument(root3), opts);
    expect(detectedStep1).toHaveLength(1);
    expect(detectedStep1[0]?.usernameField).toBe(uStep1 as unknown as HTMLInputElement);

    const otpInput = new MockInput({ type: 'text', autocomplete: 'one-time-code', name: 'totp' });
    expect(classifyInputField(otpInput as unknown as HTMLInputElement)).toBe('otp');
    const root4 = new MockElement('BODY');
    const otpBox = root4.appendChild(new MockElement('DIV'));
    otpBox.appendChild(otpInput);
    const detectedOtp = detectAuthForms(makeMockDocument(root4), opts);
    expect(detectedOtp).toHaveLength(1);
    expect(detectedOtp[0]?.otpField).toBe(otpInput as unknown as HTMLInputElement);
  });

  test('setNativeInputValue 使用 HTMLInputElement.prototype 原生 setter 并派发 input/change/blur 事件', () => {
    const opts = makeFillOpts();
    const origHtmlInput = (globalThis as { HTMLInputElement?: unknown }).HTMLInputElement;
    const origEvent = (globalThis as { Event?: unknown }).Event;

    const setterCalls: string[] = [];
    class FakeHTMLInputElement {
      private _native = '';
      set value(v: string) {
        setterCalls.push(v);
        this._native = v;
      }
      get value() {
        return this._native;
      }
    }
    class FakeEvent {
      type: string;
      bubbles?: boolean;
      composed?: boolean;
      constructor(type: string, init?: { bubbles?: boolean; composed?: boolean }) {
        this.type = type;
        this.bubbles = init?.bubbles;
        this.composed = init?.composed;
      }
    }

    (globalThis as { HTMLInputElement?: unknown }).HTMLInputElement = FakeHTMLInputElement;
    (globalThis as { Event?: unknown }).Event = FakeEvent;

    try {
      const userField = new MockInput({ type: 'email', name: 'email' });
      const pwField = new MockInput({ type: 'password', name: 'password' });
      const readonlyField = new MockInput({ type: 'text', name: 'user', readOnly: true });
      const trackedValues: string[] = [];
      pwField._valueTracker = {
        setValue: (v: string) => trackedValues.push(v),
      };

      // 模拟 React 受控元素屏蔽直接赋值的情况，验证走原生 prototype setter
      const form = {
        container: new MockElement('FORM') as unknown as HTMLElement,
        usernameField: userField as unknown as HTMLInputElement,
        passwordField: pwField as unknown as HTMLInputElement,
        newPasswordField: null,
        confirmPasswordField: null,
        otpField: null,
        allFields: [userField, pwField] as unknown as HTMLInputElement[],
      };

      const outcome = fillAuthForm(
        form,
        {
          id: '1',
          username: 'alice@zv.dev',
          password: 'Strong!Password123',
          expectedOrigin: 'https://example.com',
        },
        opts,
      );

      expect(outcome.filledUsername).toBe(true);
      expect(outcome.filledPassword).toBe(true);
      expect(setterCalls).toEqual(['alice@zv.dev', 'Strong!Password123']);
      expect(trackedValues).toEqual(['']);
      expect(userField._events).toEqual(['input', 'change', 'blur']);
      expect(pwField._events).toEqual(['input', 'change', 'blur']);

      // readonly 字段拒绝写入
      expect(setNativeInputValue(readonlyField as unknown as HTMLInputElement, 'hack', opts)).toBe(false);
    } finally {
      (globalThis as { HTMLInputElement?: unknown }).HTMLInputElement = origHtmlInput;
      (globalThis as { Event?: unknown }).Event = origEvent;
    }
  });

  test('FIN-03: isFillableInput 拦截 opacity:0 / clip / clip-path / 负坐标诱饵框，同时放行长表单正常滚动输入框', () => {
    // 1. opacity: 0
    const transparentTrap = new MockInput({ type: 'password', name: 'password' });
    expect(
      isFillableInput(transparentTrap as unknown as Element, {
        getComputedStyleFn: () => ({
          display: 'block',
          visibility: 'visible',
          opacity: '0',
        }),
        getRectFn: () => ({ width: 120, height: 32, left: 20, top: 20, right: 140, bottom: 52 }),
        getScrollOffsetFn: () => ({ scrollX: 0, scrollY: 0 }),
      }),
    ).toBe(false);

    // 2. CSS clip: rect(0px, 0px, 0px, 0px) 与 clip: rect(1px, 1px, 1px, 1px)
    const clipTrap = new MockInput({ type: 'password', name: 'password' });
    expect(
      isFillableInput(clipTrap as unknown as Element, {
        getComputedStyleFn: () => ({
          display: 'block',
          visibility: 'visible',
          opacity: '1',
          clip: 'rect(0px, 0px, 0px, 0px)',
        }),
        getRectFn: () => ({ width: 120, height: 32, left: 10, top: 10, right: 130, bottom: 42 }),
        getScrollOffsetFn: () => ({ scrollX: 0, scrollY: 0 }),
      }),
    ).toBe(false);

    expect(
      isFillableInput(clipTrap as unknown as Element, {
        getComputedStyleFn: () => ({
          display: 'block',
          visibility: 'visible',
          opacity: '1',
          clip: 'rect(1px, 1px, 1px, 1px)',
        }),
        getRectFn: () => ({ width: 120, height: 32, left: 10, top: 10, right: 130, bottom: 42 }),
        getScrollOffsetFn: () => ({ scrollX: 0, scrollY: 0 }),
      }),
    ).toBe(false);

    // 3. CSS clip-path: inset(50%) 与 circle(0px)
    expect(
      isFillableInput(clipTrap as unknown as Element, {
        getComputedStyleFn: () => ({
          display: 'block',
          visibility: 'visible',
          opacity: '1',
          clipPath: 'inset(50%)',
        }),
        getRectFn: () => ({ width: 120, height: 32, left: 10, top: 10, right: 130, bottom: 42 }),
        getScrollOffsetFn: () => ({ scrollX: 0, scrollY: 0 }),
      }),
    ).toBe(false);

    expect(
      isFillableInput(clipTrap as unknown as Element, {
        getComputedStyleFn: () => ({
          display: 'block',
          visibility: 'visible',
          opacity: '1',
          clipPath: 'circle(0px at 50% 50%)',
        }),
        getRectFn: () => ({ width: 120, height: 32, left: 10, top: 10, right: 130, bottom: 42 }),
        getScrollOffsetFn: () => ({ scrollX: 0, scrollY: 0 }),
      }),
    ).toBe(false);

    // 4. 离屏负坐标诱饵框（left: -9999px / top: -500px）
    const offscreenTrap = new MockInput({ type: 'password', name: 'password' });
    expect(
      isFillableInput(offscreenTrap as unknown as Element, {
        getComputedStyleFn: () => ({
          display: 'block',
          visibility: 'visible',
          opacity: '1',
        }),
        getRectFn: () => ({ width: 120, height: 32, left: -9999, right: -9879, top: 0, bottom: 32 }),
        getScrollOffsetFn: () => ({ scrollX: 0, scrollY: 0 }),
      }),
    ).toBe(false);

    expect(
      isFillableInput(offscreenTrap as unknown as Element, {
        getComputedStyleFn: () => ({
          display: 'block',
          visibility: 'visible',
          opacity: '1',
        }),
        getRectFn: () => ({ width: 120, height: 32, left: 20, right: 140, top: -400, bottom: -368 }),
        getScrollOffsetFn: () => ({ scrollX: 0, scrollY: 0 }),
      }),
    ).toBe(false);

    // 5. 正常长表单：页面底部尚未滚到的输入框可填
    const belowFoldField = new MockInput({ type: 'password', name: 'password' });
    expect(
      isFillableInput(belowFoldField as unknown as Element, {
        getComputedStyleFn: () => ({
          display: 'block',
          visibility: 'visible',
          opacity: '1',
        }),
        getRectFn: () => ({ width: 240, height: 36, left: 40, right: 280, top: 1800, bottom: 1836 }),
        getScrollOffsetFn: () => ({ scrollX: 0, scrollY: 0 }),
      }),
    ).toBe(true);

    // 6. 正常长表单：用户向下滚动 900px 后，位于文档上方（视口 rect.bottom < 0 但 docBottom > 0）的输入框仍可填
    const scrolledAboveViewportField = new MockInput({ type: 'email', name: 'email' });
    expect(
      isFillableInput(scrolledAboveViewportField as unknown as Element, {
        getComputedStyleFn: () => ({
          display: 'block',
          visibility: 'visible',
          opacity: '1',
        }),
        getRectFn: () => ({ width: 240, height: 36, left: 40, right: 280, top: -300, bottom: -264 }),
        getScrollOffsetFn: () => ({ scrollX: 0, scrollY: 900 }),
      }),
    ).toBe(true);
  });

  test('FIN-03: fillAuthFormForOrigin 在跨源导航 TOCTOU 时严格拒绝填充，同源时放行', () => {
    const opts = makeFillOpts();
    const userField = new MockInput({ type: 'email', name: 'email' });
    const pwField = new MockInput({ type: 'password', name: 'password' });
    const form = {
      container: new MockElement('FORM') as unknown as HTMLElement,
      usernameField: userField as unknown as HTMLInputElement,
      passwordField: pwField as unknown as HTMLInputElement,
      newPasswordField: null,
      confirmPasswordField: null,
      otpField: null,
      allFields: [userField, pwField] as unknown as HTMLInputElement[],
    };

    // 页面已从 https://github.com 跨源跳转至 https://evil.example -> 必须拒填
    const blocked = fillAuthFormForOrigin(
      form,
      {
        id: '1',
        username: 'octocat',
        password: 'SecretPassword!123',
        expectedOrigin: 'https://github.com',
      },
      'https://evil.example',
      opts,
    );
    expect(blocked.originMismatch).toBe(true);
    expect(blocked.filledUsername).toBe(false);
    expect(blocked.filledPassword).toBe(false);
    expect(userField.value).toBe('');
    expect(pwField.value).toBe('');

    // 同源时正常填充
    const allowed = fillAuthFormForOrigin(
      form,
      {
        id: '1',
        username: 'octocat',
        password: 'SecretPassword!123',
        expectedOrigin: 'https://github.com',
      },
      'https://github.com',
      opts,
    );
    expect(allowed.originMismatch).toBeUndefined();
    expect(allowed.filledUsername).toBe(true);
    expect(allowed.filledPassword).toBe(true);
    expect(userField.value).toBe('octocat');
    expect(pwField.value).toBe('SecretPassword!123');
  });
});
