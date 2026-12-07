import type { FillCredentialPayload } from '../types/messages.js';
import {
  type DetectedAuthForm,
  type FillabilityOptions,
  isFillableInput,
} from './detector.js';

export interface FillOutcome {
  filledUsername: boolean;
  filledPassword: boolean;
  filledOtp: boolean;
  originMismatch?: boolean;
}

/**
 * 使用 HTMLInputElement.prototype 原生 setter 写入值并派发标准事件，
 * 确保 React / Vue / Angular 受控组件状态同步更新。
 */
export function setNativeInputValue(
  input: HTMLInputElement | null | undefined,
  value: string,
  options?: FillabilityOptions,
): boolean {
  if (!isFillableInput(input, options)) {
    return false;
  }

  const proto =
    typeof HTMLInputElement !== 'undefined' ? HTMLInputElement.prototype : null;
  const descriptor = proto
    ? Object.getOwnPropertyDescriptor(proto, 'value')
    : undefined;

  if (descriptor?.set) {
    descriptor.set.call(input, value);
  } else {
    input.value = value;
  }

  const tracker = (
    input as unknown as { _valueTracker?: { setValue?: (val: string) => void } }
  )._valueTracker;
  if (tracker && typeof tracker.setValue === 'function') {
    tracker.setValue('');
  }

  const EventCtor =
    input.ownerDocument?.defaultView?.Event ??
    (typeof Event !== 'undefined' ? Event : undefined);

  if (EventCtor) {
    input.dispatchEvent(new EventCtor('input', { bubbles: true, composed: true }));
    input.dispatchEvent(new EventCtor('change', { bubbles: true, composed: true }));
    input.dispatchEvent(new EventCtor('blur', { bubbles: true, composed: true }));
  }

  return true;
}

/**
 * 带 expectedOrigin 强校验的防 TOCTOU 表单填充入口（FIN-03）
 * 若当前页面 origin 与后台授权填充时的 expectedOrigin 不一致，立即拒绝写入。
 */
export function fillAuthFormForOrigin(
  form: DetectedAuthForm,
  payload: FillCredentialPayload,
  currentOrigin: string,
  options?: FillabilityOptions,
): FillOutcome {
  if (!payload.expectedOrigin || currentOrigin !== payload.expectedOrigin) {
    return {
      filledUsername: false,
      filledPassword: false,
      filledOtp: false,
      originMismatch: true,
    };
  }
  return fillAuthForm(form, payload, options);
}

/**
 * 在用户显式触发后安全填充认证表单
 */
export function fillAuthForm(
  form: DetectedAuthForm,
  payload: FillCredentialPayload,
  options?: FillabilityOptions,
): FillOutcome {
  let filledUsername = false;
  let filledPassword = false;
  let filledOtp = false;

  if (form.usernameField && payload.username) {
    filledUsername = setNativeInputValue(form.usernameField, payload.username, options);
  }

  if (form.passwordField && payload.password) {
    filledPassword = setNativeInputValue(form.passwordField, payload.password, options);
  }

  if (form.otpField && payload.totpCode) {
    filledOtp = setNativeInputValue(form.otpField, payload.totpCode, options);
  }

  return { filledUsername, filledPassword, filledOtp };
}

/**
 * 将生成的强密码填入新密码框、当前密码框或焦点可写输入框
 */
export function fillGeneratedPassword(
  forms: DetectedAuthForm[],
  activeElement: Element | null,
  password: string,
  options?: FillabilityOptions,
): boolean {
  if (!password) return false;

  if (
    activeElement &&
    isFillableInput(activeElement, options) &&
    (activeElement.type || '').toLowerCase() === 'password'
  ) {
    const ok = setNativeInputValue(activeElement, password, options);
    // 若同一表单存在确认密码框，也同步填充
    for (const form of forms) {
      if (
        form.newPasswordField === activeElement &&
        form.confirmPasswordField
      ) {
        setNativeInputValue(form.confirmPasswordField, password, options);
      }
    }
    return ok;
  }

  for (const form of forms) {
    if (form.newPasswordField) {
      const ok = setNativeInputValue(form.newPasswordField, password, options);
      if (form.confirmPasswordField) {
        setNativeInputValue(form.confirmPasswordField, password, options);
      }
      if (ok) return true;
    }
    if (form.passwordField) {
      const ok = setNativeInputValue(form.passwordField, password, options);
      if (ok) return true;
    }
  }

  if (activeElement && isFillableInput(activeElement, options)) {
    return setNativeInputValue(activeElement, password, options);
  }

  return false;
}
