import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extRoot = path.resolve(__dirname, '..');

const targetArg = process.argv.find((arg) => arg.startsWith('--target='));
const target = targetArg ? targetArg.split('=')[1] : 'all';
const skipBuild = process.argv.includes('--skip-build');

if (!['all', 'chromium', 'firefox'].includes(target)) {
  console.error(`[package-dist] 不支持的目标: ${target}（仅支持 all / chromium / firefox）`);
  process.exit(1);
}

/**
 * 解析并校验可选的 Chromium 公钥（ZV_EXTENSION_MANIFEST_KEY）
 *
 * 安全红线：
 * - 仅接受 SPKI 公钥（Base64 DER 或 PEM PUBLIC KEY 文本）；
 * - 若误传私钥（含 PRIVATE KEY），立即拒绝并中止！
 */
function parseManifestPublicKey(rawInput) {
  const trimmed = rawInput.trim();
  if (!trimmed) return null;

  let content = trimmed;
  if (fs.existsSync(trimmed) && fs.statSync(trimmed).isFile()) {
    content = fs.readFileSync(trimmed, 'utf8').trim();
  }

  if (/PRIVATE\s+KEY/i.test(content)) {
    console.error(
      '[package-dist] 安全拒绝：检测到私钥内容！ZV_EXTENSION_MANIFEST_KEY 只能填写公钥（SPKI DER Base64 / PUBLIC KEY PEM），绝不可将私钥写入 manifest.json。',
    );
    process.exit(1);
  }

  const base64Body = content
    .replace(/-----BEGIN\s+PUBLIC\s+KEY-----/gi, '')
    .replace(/-----END\s+PUBLIC\s+KEY-----/gi, '')
    .replace(/\s+/g, '');

  if (!base64Body || !/^[A-Za-z0-9+/=]+$/.test(base64Body)) {
    console.error('[package-dist] ZV_EXTENSION_MANIFEST_KEY 格式非法，请提供有效的 Base64 SPKI 公钥');
    process.exit(1);
  }

  const der = Buffer.from(base64Body, 'base64');
  try {
    crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch (err) {
    console.error(
      `[package-dist] ZV_EXTENSION_MANIFEST_KEY 不是有效的 SPKI DER 公钥: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exit(1);
  }

  return { base64Key: der.toString('base64'), der };
}

/**
 * 按 Chromium 官方规则计算 32 位扩展 ID：
 * SHA-256(SPKI DER 公钥) 取前 16 字节（32 个十六进制半字节），将 0..f 映射至 a..p
 */
export function computeChromiumExtensionIdFromDer(derBytes) {
  const digest = crypto.createHash('sha256').update(derBytes).digest();
  const hex = digest.subarray(0, 16).toString('hex');
  let id = '';
  for (const ch of hex) {
    const nibble = Number.parseInt(ch, 16);
    id += String.fromCharCode('a'.charCodeAt(0) + nibble);
  }
  return id;
}

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function createZipArchive(sourceDir, zipFilePath) {
  if (fs.existsSync(zipFilePath)) {
    fs.unlinkSync(zipFilePath);
  }
  execFileSync('zip', ['-r', '-q', zipFilePath, '.'], {
    cwd: sourceDir,
    stdio: 'inherit',
  });
}

function runNodeScript(scriptName, args = []) {
  execFileSync(process.execPath, [path.join(__dirname, scriptName), ...args], {
    cwd: extRoot,
    env: process.env,
    stdio: 'inherit',
  });
}

function readPackageVersion() {
  const pkg = JSON.parse(fs.readFileSync(path.join(extRoot, 'package.json'), 'utf8'));
  return pkg.version || '0.1.0';
}

function main() {
  const version = readPackageVersion();
  const defaultServerUrl =
    (process.env.VITE_DEFAULT_SERVER_URL ?? '').trim().replace(/\/+$/, '') ||
    'http://127.0.0.1:8080';
  const manifestKeyRaw = process.env.ZV_EXTENSION_MANIFEST_KEY ?? '';
  const parsedKey = manifestKeyRaw ? parseManifestPublicKey(manifestKeyRaw) : null;

  const targets = target === 'all' ? ['chromium', 'firefox'] : [target];
  const artifacts = [];
  let computedChromiumId = null;

  for (const t of targets) {
    const dirName = t === 'firefox' ? 'dist-firefox' : 'dist';
    const dirPath = path.join(extRoot, dirName);

    if (!skipBuild) {
      runNodeScript('build.mjs', t === 'firefox' ? ['--target=firefox'] : []);
    }

    if (t === 'chromium' && parsedKey) {
      const manifestPath = path.join(dirPath, 'manifest.json');
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      manifest.key = parsedKey.base64Key;
      fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
      computedChromiumId = computeChromiumExtensionIdFromDer(parsedKey.der);
    }

    runNodeScript(
      'verify-dist.mjs',
      t === 'firefox' ? ['--dir=dist-firefox', '--target=firefox'] : ['--dir=dist', '--target=chromium'],
    );

    const zipName = `zerovault-extension-${t}-v${version}.zip`;
    const zipPath = path.join(extRoot, zipName);
    createZipArchive(dirPath, zipPath);

    const sizeBytes = fs.statSync(zipPath).size;
    const sha256 = sha256File(zipPath);
    artifacts.push({
      target: t,
      dirPath,
      zipPath,
      sizeBytes,
      sha256,
    });
  }

  console.log('\n================ ZeroVault 扩展分发包构建汇总 ================');
  console.log(`版本: v${version}`);
  console.log(`默认服务端地址: ${defaultServerUrl}`);
  for (const item of artifacts) {
    console.log(
      `\n[${item.target.toUpperCase()}]\n  解压目录: ${item.dirPath}\n  分发压缩包: ${item.zipPath}\n  压缩包大小: ${(item.sizeBytes / 1024).toFixed(1)} KB (${item.sizeBytes} bytes)\n  SHA-256:    ${item.sha256}`,
    );
  }

  if (computedChromiumId) {
    console.log('\n[固定 Chromium 扩展 ID（已写入公钥 manifest.key）]');
    console.log(`  扩展 ID:         ${computedChromiumId}`);
    console.log(`  ZV_CORS_ORIGINS: chrome-extension://${computedChromiumId}`);
  } else if (targets.includes('chromium')) {
    console.log(
      '\n[提示] 未设置 ZV_EXTENSION_MANIFEST_KEY，未写入固定公钥；首次以“加载已解压扩展”安装后，请在 chrome://extensions/ 复制 32 位扩展 ID 并将其 chrome-extension://<ID> 加入服务端 ZV_CORS_ORIGINS。',
    );
  }
  console.log('==============================================================\n');
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectRun) {
  main();
}
