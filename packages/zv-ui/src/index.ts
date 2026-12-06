export { VaultApp, ZeroVaultApp, type VaultAppProps, type ZeroVaultAppProps } from './VaultApp.js';
export {
  createWebPlatformAdapter,
  isSafeHttpUrl,
  type PlatformAdapter,
} from './platform.js';

// 可供 Chrome MV3 Extension 与 Tauri 桌面端直接复用的原子组件与工具
export { ItemTypeBadge, ItemTypeIcon } from './components/ItemTypeIcon.js';
export { PasswordDisplay, type PasswordDisplayProps } from './components/PasswordDisplay.js';
export {
  PasswordGeneratorPanel,
  type PasswordGeneratorPanelProps,
} from './components/PasswordGeneratorPanel.js';
export {
  estimateUiPasswordEntropy,
  PasswordStrengthBar,
  type PasswordStrengthBarProps,
} from './components/PasswordStrengthBar.js';
export { ToastViewport, type ToastMessage } from './components/ToastViewport.js';
export { TotpCodeCard, type TotpCodeCardProps } from './components/TotpCodeCard.js';
export {
  createEmptyItemData,
  getItemSubtitle,
  ITEM_KIND_META,
  matchesItemSearch,
  URI_MATCH_MODE_LABELS,
} from './utils/itemHelpers.js';
