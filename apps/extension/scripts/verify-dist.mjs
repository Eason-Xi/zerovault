import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extRoot = path.resolve(__dirname, '..');

const dirArg = process.argv.find((a) => a.startsWith('--dir='));
const targetArg = process.argv.find((a) => a.startsWith('--target='));
const outDir = path.resolve(extRoot, dirArg ? dirArg.split('=')[1] : 'dist');
const target = targetArg ? targetArg.split('=')[1] : 'chromium';

function fail(msg) {
  console.error(`[verify-dist] 校验失败: ${msg}`);
  process.exit(1);
}

function assertFileExists(relPath) {
  const full = path.join(outDir, relPath);
  if (!fs.existsSync(full)) {
    fail(`缺失必要构建产物: ${relPath}`);
  }
  const stat = fs.statSync(full);
  if (stat.size <= 0) {
    fail(`文件体积为空: ${relPath}`);
  }
  return full;
}

function verifyPngSize(filePath, expectedSize) {
  const buf = fs.readFileSync(filePath);
  const pngSig = '89504e470d0a1a0a';
  if (buf.subarray(0, 8).toString('hex') !== pngSig) {
    fail(`非法 PNG 文件头: ${filePath}`);
  }
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  if (width !== expectedSize || height !== expectedSize) {
    fail(`图标 ${filePath} 尺寸为 ${width}x${height}，期望 ${expectedSize}x${expectedSize}`);
  }
}

function verifyNoInlineScripts(htmlRelPath) {
  const full = assertFileExists(htmlRelPath);
  const html = fs.readFileSync(full, 'utf8');
  const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  for (const [, attrs, body] of scriptTags) {
    const srcMatch = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    if (!srcMatch && body.trim().length > 0) {
      fail(`${htmlRelPath} 检测到内联 <script>，违反 MV3 CSP！`);
    }
    if (srcMatch) {
      const srcVal = srcMatch[1];
      if (/^https?:\/\//i.test(srcVal)) {
        fail(`${htmlRelPath} 检测到远程脚本加载，违反 MV3 CSP！`);
      }
      const normalized = srcVal.replace(/^\.\//, '').replace(/^\//, '');
      assertFileExists(normalized);
    }
  }
  if (/\son(?:click|load|submit|change|input|error)\s*=/i.test(html)) {
    fail(`${htmlRelPath} 检测到内联事件处理器，违反 MV3 CSP！`);
  }
}

const manifestPath = assertFileExists('manifest.json');
let manifest;
try {
  manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
} catch (err) {
  fail(`manifest.json 不是合法 JSON: ${err}`);
}

if (manifest.manifest_version !== 3) {
  fail(`manifest_version 必须为 3，当前为 ${manifest.manifest_version}`);
}

const csp = manifest.content_security_policy?.extension_pages ?? '';
if (
  !csp.includes("script-src 'self' 'wasm-unsafe-eval'") ||
  !csp.includes("object-src 'none'") ||
  /unsafe-inline|'unsafe-eval'|https?:\/\//i.test(csp)
) {
  fail(`CSP 配置不符合严格安全策略: ${csp}`);
}

let bgRelPath;
const permissions = Array.isArray(manifest.permissions) ? manifest.permissions : [];
if (target === 'firefox') {
  if (!manifest.browser_specific_settings?.gecko?.id) {
    fail('Firefox manifest 缺少 browser_specific_settings.gecko.id');
  }
  if (permissions.includes('offscreen')) {
    fail('Firefox manifest 不得声明 Chromium 专属的 offscreen 权限');
  }
  for (const bgScript of manifest.background?.scripts ?? []) {
    assertFileExists(bgScript);
  }
  bgRelPath = manifest.background?.scripts?.[0] ?? 'background.js';
  assertFileExists(manifest.options_ui?.page ?? '');
} else {
  if (!permissions.includes('offscreen')) {
    fail('Chromium manifest 缺少后台剪贴板清理所需的 offscreen 权限');
  }
  bgRelPath = manifest.background?.service_worker ?? '';
  assertFileExists(bgRelPath);
  assertFileExists(manifest.options_page ?? '');
}

const bgFullPath = assertFileExists(bgRelPath);
const bgCode = fs.readFileSync(bgFullPath, 'utf8');
if (bgCode.includes('data:application/wasm;base64')) {
  fail(`${bgRelPath} 包含重复的 base64 WASM 内联，请检查构建脚本`);
}
const bgSizeBytes = fs.statSync(bgFullPath).size;
if (bgSizeBytes >= 500 * 1024) {
  fail(`${bgRelPath} 体积异常偏大 (${bgSizeBytes} bytes >= 500 KB)`);
}

assertFileExists(manifest.action?.default_popup ?? '');

for (const size of [16, 32, 48, 128]) {
  const iconRel = manifest.icons?.[String(size)];
  if (!iconRel) fail(`manifest.icons 缺少 ${size} 尺寸声明`);
  const iconFull = assertFileExists(iconRel);
  verifyPngSize(iconFull, size);

  const actionIconRel = manifest.action?.default_icon?.[String(size)];
  if (!actionIconRel) fail(`manifest.action.default_icon 缺少 ${size} 尺寸声明`);
  assertFileExists(actionIconRel);
}

assertFileExists('zv_wasm_bg.wasm');

for (const cs of manifest.content_scripts ?? []) {
  for (const jsRel of cs.js ?? []) {
    const csFull = assertFileExists(jsRel);
    const code = fs.readFileSync(csFull, 'utf8');
    if (/^\s*(import|export)\s/m.test(code)) {
      fail(`${jsRel} 含有顶层 ESM import/export，Content Script 必须为自包含 IIFE`);
    }
  }
}

verifyNoInlineScripts('popup.html');
verifyNoInlineScripts('options.html');
if (target === 'chromium') {
  verifyNoInlineScripts('offscreen.html');
} else if (fs.existsSync(path.join(outDir, 'offscreen.html'))) {
  fail('Firefox 产物目录不应包含 Chromium 专属的 offscreen.html');
}

console.log(
  `[verify-dist] 全部校验通过 (${outDir}): manifest.json / CSP(object-src 'none') / WASM / PNG(16,32,48,128) / IIFE content.js / ${target === 'chromium' ? 'offscreen.html / ' : ''}零内联脚本`,
);
