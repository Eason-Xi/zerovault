import { IndexedDbStorage, WasmCryptoProvider } from '@zerovault/client';
import { createWebPlatformAdapter, ZeroVaultApp } from '@zerovault/ui';
import '@zerovault/ui/styles.css';
import wasmUrl from '@zv-wasm/zv_wasm_bg.wasm?url';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

const crypto = new WasmCryptoProvider({ wasmSource: wasmUrl });
const storage = new IndexedDbStorage();
const platform = createWebPlatformAdapter();
const defaultServerUrl =
  import.meta.env.VITE_DEFAULT_SERVER_URL || 'http://127.0.0.1:8080';

if (import.meta.env.PROD && typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    void navigator.serviceWorker.register('/sw.js').catch(() => {
      // Service Worker 注册失败不影响主应用运行
    });
  });
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ZeroVaultApp
      crypto={crypto}
      storage={storage}
      defaultServerUrl={defaultServerUrl}
      invitationServerUrl={import.meta.env.VITE_REQUIRE_REGISTRATION_CODE === 'true' ? defaultServerUrl : undefined}
      platform={platform}
    />
  </StrictMode>,
);
