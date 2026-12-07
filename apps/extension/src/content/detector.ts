export type DetectedFieldKind = 'username' | 'password' | 'new-password' | 'otp';

export interface DetectedAuthForm {
  container: HTMLElement;
  usernameField: HTMLInputElement | null;
  passwordField: HTMLInputElement | null;
  newPasswordField: HTMLInputElement | null;
  confirmPasswordField: HTMLInputElement | null;
  otpField: HTMLInputElement | null;
  allFields: HTMLInputElement[];
}

export interface FillabilityOptions {
  getComputedStyleFn?: (
    el: Element,
  ) => Pick<CSSStyleDeclaration, 'display' | 'visibility'> & {
    opacity?: string;
    clip?: string;
    clipPath?: string;
  };
  getRectFn?: (el: Element) => {
    width: number;
    height: number;
    left?: number;
    top?: number;
    right?: number;
    bottom?: number;
  };
  getScrollOffsetFn?: () => { scrollX: number; scrollY: number };
}

const NON_TEXT_INPUT_TYPES = new Set([
  'hidden',
  'button',
  'submit',
  'reset',
  'checkbox',
  'radio',
  'file',
  'image',
  'range',
  'color',
  'date',
  'datetime-local',
  'month',
  'time',
  'week',
]);

const OTP_PATTERN =
  /\b(otp|totp|2fa|mfa|one[-_ ]?time[-_ ]?code|passcode|pin|vcode|verify[-_ ]?code|auth[-_ ]?code)\b|验证码|动态码|口令/i;
const NEW_PASSWORD_PATTERN =
  /\b(new[-_ ]?pass(word)?|confirm[-_ ]?pass(word)?|repeat[-_ ]?pass(word)?|retype[-_ ]?pass(word)?|pass(word)?[-_ ]?confirm)\b|新密码|确认密码|重复密码/i;
const CONFIRM_PASSWORD_PATTERN =
  /\b(confirm|repeat|retype|verify)[-_ ]?pass(word)?\b|确认密码|重复密码/i;
const USERNAME_PATTERN =
  /\b(user(name)?|e?mail|account|login|identifier|uid|phone|mobile|tel|handle|acct)\b|账号|用户名|邮箱|手机|登录名/i;
const SEARCH_PATTERN = /\b(search|query|keyword|filter|find)\b|搜索|查找/i;
const LOGIN_SUBMIT_HINT_PATTERN =
  /\b(sign[- ]?in|log[- ]?in|continue|next|submit|verify|auth)\b|登录|下一步|继续|验证|提交/i;

function getAttrDescriptor(input: HTMLInputElement): string {
  const attrs = [
    input.getAttribute('autocomplete') ?? '',
    input.getAttribute('name') ?? '',
    input.getAttribute('id') ?? '',
    input.getAttribute('placeholder') ?? '',
    input.getAttribute('aria-label') ?? '',
    input.getAttribute('data-testid') ?? '',
  ];
  return attrs.join(' ').trim();
}

/**
 * 检测常见 CSS 视觉裁剪隐藏（如 sr-only 使用的 clip: rect(0, 0, 0, 0) / clip-path: inset(50%)）
 */
function isClipHidden(clipRaw?: string, clipPathRaw?: string): boolean {
  const clip = (clipRaw ?? '').trim().toLowerCase();
  if (clip && clip !== 'auto' && clip !== 'none') {
    const rectMatch = clip.match(
      /^rect\(\s*([^,\s]+)[,\s]+([^,\s]+)[,\s]+([^,\s]+)[,\s]+([^,\s]+)\s*\)$/i,
    );
    if (rectMatch) {
      const top = Number.parseFloat(rectMatch[1]!);
      const right = Number.parseFloat(rectMatch[2]!);
      const bottom = Number.parseFloat(rectMatch[3]!);
      const left = Number.parseFloat(rectMatch[4]!);
      if (
        Number.isFinite(top) &&
        Number.isFinite(right) &&
        Number.isFinite(bottom) &&
        Number.isFinite(left) &&
        (bottom <= top || right <= left)
      ) {
        return true;
      }
    }
  }

  const clipPath = (clipPathRaw ?? '').trim().toLowerCase();
  if (clipPath && clipPath !== 'none') {
    const insetMatch = clipPath.match(/^inset\(\s*([^)]+)\)/i);
    if (insetMatch) {
      // 去掉 round ... 半径后缀，仅保留 1~4 个裁剪边值
      const edgePart = insetMatch[1]!.split(/\bround\b/i)[0]?.trim() ?? '';
      const tokens = edgePart.split(/\s+/).filter(Boolean);
      if (tokens.length >= 1 && tokens.length <= 4) {
        const parsePercent = (tok: string): number | null =>
          tok.endsWith('%') ? Number.parseFloat(tok) : null;
        const [tTok, rTok, bTok, lTok] = [
          tokens[0]!,
          tokens[1] ?? tokens[0]!,
          tokens[2] ?? tokens[0]!,
          tokens[3] ?? tokens[1] ?? tokens[0]!,
        ];
        const t = parsePercent(tTok);
        const r = parsePercent(rTok);
        const b = parsePercent(bTok);
        const l = parsePercent(lTok);
        if (
          (t !== null && b !== null && t + b >= 100) ||
          (l !== null && r !== null && l + r >= 100) ||
          t === 100 ||
          r === 100 ||
          b === 100 ||
          l === 100
        ) {
          return true;
        }
      }
    }

    if (/^circle\(\s*0(?:px|%|em|rem|vw|vh)?(?:\s+at\b|\s*\))/i.test(clipPath)) {
      return true;
    }
    if (/^ellipse\(\s*0(?:px|%|em|rem|vw|vh)?\b/i.test(clipPath)) {
      return true;
    }
    if (/^polygon\(\s*(?:0(?:px|%)?\s+0(?:px|%)?\s*,?\s*)+\)$/i.test(clipPath)) {
      return true;
    }
  }

  return false;
}

/**
 * 判定输入框是否安全可填充（FIN-03）：
 * 1. 跳过 disabled / readonly / hidden / aria-hidden="true" / 非文本类型；
 * 2. 跳过 display:none / visibility:hidden|collapse / opacity:0 / CSS clip & clip-path 隐藏；
 * 3. 跳过宽高 <= 0 以及移出文档可见区域的负坐标离屏诱饵框；
 *    设计权衡：结合 window.scrollX / window.scrollY 将视口坐标换算为文档绝对坐标，
 *    仅拦截 docRight <= 0 || docBottom <= 0 || docLeft < -100 || docTop < -100 的离屏诱饵，
 *    绝不误伤用户需要向下滚动或已向下滚动经过的正常长表单输入框。
 */
export function isFillableInput(
  el: Element | null | undefined,
  options?: FillabilityOptions,
): el is HTMLInputElement {
  if (!el || el.tagName?.toUpperCase() !== 'INPUT') {
    return false;
  }
  const input = el as HTMLInputElement;
  if (input.disabled || input.readOnly) {
    return false;
  }
  const type = (input.getAttribute('type') || input.type || 'text').toLowerCase();
  if (NON_TEXT_INPUT_TYPES.has(type)) {
    return false;
  }
  if (input.hidden || input.getAttribute('aria-hidden') === 'true') {
    return false;
  }

  const styleFn =
    options?.getComputedStyleFn ??
    (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function'
      ? (node: Element) => window.getComputedStyle(node)
      : undefined);

  if (styleFn) {
    const style = styleFn(input);
    const parsedOpacity = Number.parseFloat(style.opacity || '1');
    if (
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      style.visibility === 'collapse' ||
      parsedOpacity === 0 ||
      isClipHidden(style.clip, style.clipPath)
    ) {
      return false;
    }
  }

  const rectFn: NonNullable<FillabilityOptions['getRectFn']> =
    options?.getRectFn ??
    ((node: Element) =>
      typeof node.getBoundingClientRect === 'function'
        ? node.getBoundingClientRect()
        : { width: 1, height: 1 });

  const rect = rectFn(input);
  if (rect.width <= 0 || rect.height <= 0) {
    return false;
  }

  const scroll = options?.getScrollOffsetFn
    ? options.getScrollOffsetFn()
    : {
        scrollX: typeof window !== 'undefined' ? (window.scrollX ?? 0) : 0,
        scrollY: typeof window !== 'undefined' ? (window.scrollY ?? 0) : 0,
      };

  const docLeft = typeof rect.left === 'number' ? rect.left + scroll.scrollX : undefined;
  const docTop = typeof rect.top === 'number' ? rect.top + scroll.scrollY : undefined;
  const docRight =
    typeof rect.right === 'number'
      ? rect.right + scroll.scrollX
      : docLeft !== undefined
        ? docLeft + rect.width
        : undefined;
  const docBottom =
    typeof rect.bottom === 'number'
      ? rect.bottom + scroll.scrollY
      : docTop !== undefined
        ? docTop + rect.height
        : undefined;

  if (
    (docRight !== undefined && docRight <= 0) ||
    (docBottom !== undefined && docBottom <= 0) ||
    (docLeft !== undefined && docLeft < -100) ||
    (docTop !== undefined && docTop < -100)
  ) {
    return false;
  }

  return true;
}

/**
 * 识别单个输入框语义角色（username / password / new-password / otp）
 */
export function classifyInputField(input: HTMLInputElement): DetectedFieldKind | null {
  const type = (input.getAttribute('type') || input.type || 'text').toLowerCase();
  if (NON_TEXT_INPUT_TYPES.has(type)) {
    return null;
  }

  const autocomplete = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  const descriptor = getAttrDescriptor(input);

  if (autocomplete.includes('one-time-code')) {
    return 'otp';
  }

  if (type === 'password') {
    if (autocomplete.includes('new-password') || NEW_PASSWORD_PATTERN.test(descriptor)) {
      return 'new-password';
    }
    return 'password';
  }

  if (type !== 'email' && OTP_PATTERN.test(descriptor)) {
    return 'otp';
  }

  if (type === 'search' || input.getAttribute('role') === 'searchbox') {
    return null;
  }

  if (
    autocomplete.includes('username') ||
    autocomplete.includes('email') ||
    type === 'email'
  ) {
    return 'username';
  }

  if (SEARCH_PATTERN.test(descriptor) && !USERNAME_PATTERN.test(descriptor)) {
    return null;
  }

  if ((type === 'text' || type === 'tel' || type === '') && USERNAME_PATTERN.test(descriptor)) {
    return 'username';
  }

  return null;
}

function findSpaContainer(input: HTMLInputElement, doc: Document): HTMLElement {
  if (input.form) {
    return input.form;
  }

  let cur: HTMLElement | null = input.parentElement;
  let best: HTMLElement | null = null;
  let depth = 0;

  while (cur && cur !== doc.body && cur !== doc.documentElement && depth < 6) {
    const tag = cur.tagName.toUpperCase();
    if (
      tag === 'FORM' ||
      cur.getAttribute('role') === 'dialog' ||
      tag === 'MAIN' ||
      tag === 'SECTION'
    ) {
      return cur;
    }
    const inputCount = cur.querySelectorAll('input').length;
    const buttonCount = cur.querySelectorAll('button, input[type="submit"], [role="button"]').length;
    if (inputCount >= 1 && buttonCount >= 1) {
      best = cur;
      if (inputCount >= 2) {
        return cur;
      }
    }
    cur = cur.parentElement;
    depth += 1;
  }

  return best ?? input.parentElement ?? doc.body ?? doc.documentElement;
}

function containerHasLoginSubmitHint(container: HTMLElement): boolean {
  const buttons = container.querySelectorAll(
    'button, input[type="submit"], input[type="button"], [role="button"]',
  );
  for (const btn of Array.from(buttons)) {
    const text =
      (btn.textContent ?? '') +
      ' ' +
      (btn.getAttribute('value') ?? '') +
      ' ' +
      (btn.getAttribute('aria-label') ?? '');
    if (btn.getAttribute('type') === 'submit' || LOGIN_SUBMIT_HINT_PATTERN.test(text)) {
      return true;
    }
  }
  return false;
}

/**
 * 扫描文档中的传统 <form> 与现代无 <form> SPA 登录/改密/两步登录表单
 */
export function detectAuthForms(
  doc: Document,
  options?: FillabilityOptions,
): DetectedAuthForm[] {
  const allInputs = Array.from(doc.querySelectorAll('input'));
  const groups = new Map<HTMLElement, HTMLInputElement[]>();

  for (const input of allInputs) {
    if (!isFillableInput(input, options)) {
      continue;
    }
    const kind = classifyInputField(input);
    if (!kind) {
      continue;
    }
    const container = input.form ?? findSpaContainer(input, doc);
    const list = groups.get(container) ?? [];
    list.push(input);
    groups.set(container, list);
  }

  const results: DetectedAuthForm[] = [];

  for (const [container, fields] of groups.entries()) {
    let usernameField: HTMLInputElement | null = null;
    let passwordField: HTMLInputElement | null = null;
    let newPasswordField: HTMLInputElement | null = null;
    let confirmPasswordField: HTMLInputElement | null = null;
    let otpField: HTMLInputElement | null = null;

    for (const field of fields) {
      const kind = classifyInputField(field);
      if (kind === 'username' && !usernameField) {
        usernameField = field;
      } else if (kind === 'password' && !passwordField) {
        passwordField = field;
      } else if (kind === 'new-password') {
        const desc = getAttrDescriptor(field);
        if (!newPasswordField && !CONFIRM_PASSWORD_PATTERN.test(desc)) {
          newPasswordField = field;
        } else if (!confirmPasswordField) {
          confirmPasswordField = field;
        }
      } else if (kind === 'otp' && !otpField) {
        otpField = field;
      }
    }

    if (!newPasswordField && confirmPasswordField) {
      newPasswordField = confirmPasswordField;
      confirmPasswordField = null;
    }

    const hasPasswordOrOtp = Boolean(passwordField || newPasswordField || otpField);
    const isTwoStepUsername =
      Boolean(usernameField) &&
      (container.tagName.toUpperCase() === 'FORM' ||
        containerHasLoginSubmitHint(container) ||
        Boolean(usernameField?.getAttribute('autocomplete')?.includes('username')) ||
        usernameField?.type.toLowerCase() === 'email');

    if (!hasPasswordOrOtp && !isTwoStepUsername) {
      continue;
    }

    results.push({
      container,
      usernameField,
      passwordField,
      newPasswordField,
      confirmPasswordField,
      otpField,
      allFields: fields,
    });
  }

  return results;
}
