import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { build } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(extRoot, '../..');
const wasmPkgDir = path.resolve(repoRoot, 'packages/zv-wasm-pkg');

const targetArg = process.argv.find((arg) => arg.startsWith('--target='));
const target = targetArg ? targetArg.split('=')[1] : 'chromium';
if (target !== 'chromium' && target !== 'firefox') {
  console.error(`[extension-build] 不支持的目标类型: ${target}`);
  process.exit(1);
}

const outDirName = target === 'firefox' ? 'dist-firefox' : 'dist';
const outDir = path.resolve(extRoot, outDirName);

function resolveInjectedDefaultServerUrl() {
  const raw = (process.env.VITE_DEFAULT_SERVER_URL ?? '').trim().replace(/\/+$/, '');
  if (!raw) {
    return 'http://127.0.0.1:8080';
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    console.error(`[extension-build] 非法的 VITE_DEFAULT_SERVER_URL: ${raw}`);
    process.exit(1);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    console.error(`[extension-build] VITE_DEFAULT_SERVER_URL 仅支持 http/https: ${raw}`);
    process.exit(1);
  }
  return raw;
}

const defaultServerUrl = resolveInjectedDefaultServerUrl();
const sharedDefine = {
  'import.meta.env.VITE_DEFAULT_SERVER_URL': JSON.stringify(defaultServerUrl),
};

/**
 * 阻止 Vite/Rollup 将 new URL('...zv_wasm_bg.wasm', import.meta.url) 内联为 base64 或生成重复副本；
 * 扩展后台运行时通过 chrome.runtime.getURL('zv_wasm_bg.wasm') 直接加载根目录 zv_wasm_bg.wasm。
 */
function preventWasmInlinePlugin() {
  return {
    name: 'zv-prevent-wasm-inline',
    transform(code, id) {
      if (!code.includes('zv_wasm_bg.wasm')) {
        return null;
      }
      if (!/\.(?:[cm]?[jt]sx?)(?:\?.*)?$/.test(id)) {
        return null;
      }
      const next = code.replace(
        /new URL\(\s*['"][^'"]*zv_wasm_bg\.wasm['"]\s*,\s*import\.meta\.url\s*\)/g,
        "new URL('./zv_wasm_bg.wasm', globalThis.location?.href ?? 'https://localhost/')",
      );
      if (next === code) {
        return null;
      }
      return { code: next, map: null };
    },
  };
}

const wasmBinaryPath = path.join(wasmPkgDir, 'zv_wasm_bg.wasm');
const wasmGluePath = path.join(wasmPkgDir, 'zv_wasm.js');
if (!fs.existsSync(wasmBinaryPath) || !fs.existsSync(wasmGluePath)) {
  console.error(
    `[extension-build] 未找到 packages/zv-wasm-pkg 构建产物，请先在仓库根目录执行 ./scripts/build-wasm.sh`,
  );
  process.exit(1);
}

async function runBuild() {
  console.log(
    `[extension-build] 开始构建 ZeroVault 扩展 (${target}) -> ${outDirName}/ (默认服务端: ${defaultServerUrl})`,
  );
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  // Pass 1: Popup & Options React 页面（Chromium 同步打包最小化 offscreen.html）
  const pageInputs = {
    popup: path.resolve(extRoot, 'popup.html'),
    options: path.resolve(extRoot, 'options.html'),
    ...(target === 'chromium'
      ? { offscreen: path.resolve(extRoot, 'offscreen.html') }
      : {}),
  };

  await build({
    configFile: false,
    root: extRoot,
    base: './',
    publicDir: false,
    define: sharedDefine,
    plugins: [react(), preventWasmInlinePlugin()],
    resolve: {
      alias: {
        '@zv-wasm': wasmPkgDir,
      },
    },
    build: {
      target: 'es2022',
      outDir: outDirName,
      emptyOutDir: true,
      sourcemap: false,
      rollupOptions: {
        input: pageInputs,
        output: {
          entryFileNames: 'assets/[name]-[hash].js',
          chunkFileNames: 'assets/[name]-[hash].js',
          assetFileNames: 'assets/[name]-[hash].[ext]',
        },
      },
    },
  });

  // Pass 2: Background Service Worker (ES Module 单文件 + 打包 zv-wasm 胶水)
  await build({
    configFile: false,
    root: extRoot,
    base: './',
    publicDir: false,
    define: sharedDefine,
    plugins: [preventWasmInlinePlugin()],
    resolve: {
      alias: {
        '@zv-wasm': wasmPkgDir,
      },
    },
    build: {
      target: 'es2022',
      outDir: outDirName,
      emptyOutDir: false,
      sourcemap: false,
      lib: {
        entry: path.resolve(extRoot, 'src/background/index.ts'),
        formats: ['es'],
        fileName: () => 'background.js',
      },
      rollupOptions: {
        output: {
          inlineDynamicImports: true,
          assetFileNames: 'assets/[name]-[hash].[ext]',
        },
      },
    },
  });

  // Pass 3: Content Script (绝对自包含 IIFE 单文件，无任何 ESM import)
  await build({
    configFile: false,
    root: extRoot,
    base: './',
    publicDir: false,
    build: {
      target: 'es2022',
      outDir: outDirName,
      emptyOutDir: false,
      sourcemap: false,
      lib: {
        entry: path.resolve(extRoot, 'src/content/index.ts'),
        name: 'ZeroVaultContent',
        formats: ['iife'],
        fileName: () => 'content.js',
      },
      rollupOptions: {
        output: {
          inlineDynamicImports: true,
        },
      },
    },
  });

  // Pass 4: 复制 manifest.json、多尺寸图标与 zv_wasm_bg.wasm
  const manifestSource =
    target === 'firefox'
      ? path.join(extRoot, 'public/manifest.firefox.json')
      : path.join(extRoot, 'public/manifest.json');
  fs.copyFileSync(manifestSource, path.join(outDir, 'manifest.json'));

  const iconsOutDir = path.join(outDir, 'icons');
  fs.mkdirSync(iconsOutDir, { recursive: true });
  for (const size of [16, 32, 48, 128]) {
    const file = `icon-${size}.png`;
    fs.copyFileSync(
      path.join(extRoot, 'public/icons', file),
      path.join(iconsOutDir, file),
    );
  }

  fs.copyFileSync(wasmBinaryPath, path.join(outDir, 'zv_wasm_bg.wasm'));

  // 清理构建过程中因 Fallback URL 生成的冗余 assets/*.wasm 副本（后台通过 chrome.runtime.getURL('zv_wasm_bg.wasm') 加载根目录 WASM）
  const assetsDir = path.join(outDir, 'assets');
  if (fs.existsSync(assetsDir)) {
    for (const file of fs.readdirSync(assetsDir)) {
      if (file.endsWith('.wasm')) {
        fs.unlinkSync(path.join(assetsDir, file));
      }
    }
  }

  console.log(`[extension-build] 构建完成: ${outDir}`);
}

runBuild().catch((err) => {
  console.error('[extension-build] 构建失败:', err);
  process.exit(1);
});
