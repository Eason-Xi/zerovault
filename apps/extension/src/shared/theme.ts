import type { ThemePreference } from '@zerovault/client';

/**
 * 同步设置 @zerovault/ui 主题属性（data-zv-theme）
 */
export function applyThemePreference(theme: ThemePreference): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  if (theme === 'system') {
    delete root.dataset.zvTheme;
  } else {
    root.dataset.zvTheme = theme;
  }
}
