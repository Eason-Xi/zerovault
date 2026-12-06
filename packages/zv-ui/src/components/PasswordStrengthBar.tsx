/**
 * 与 zv-core/src/audit.rs 一致的轻量 UI 实时密码熵值估算（仅用于前端强度条实时反馈；权威审计由 zv-wasm audit_vault 执行）
 */
export function estimateUiPasswordEntropy(password: string): number {
  if (!password) return 0;
  const common = new Set([
    'password',
    '123456',
    '12345678',
    '123456789',
    'qwerty',
    'abc123',
    'letmein',
    'admin',
    'welcome',
    'monkey',
    'dragon',
    'iloveyou',
    'sunshine',
    'princess',
    'passw0rd',
    'p@ssw0rd',
    'zerovault',
  ]);
  if (common.has(password.toLowerCase())) {
    return 12;
  }

  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;
  let hasNonAscii = false;

  const chars = Array.from(password);
  for (const ch of chars) {
    const code = ch.codePointAt(0) ?? 0;
    if (code >= 97 && code <= 122) hasLower = true;
    else if (code >= 65 && code <= 90) hasUpper = true;
    else if (code >= 48 && code <= 57) hasDigit = true;
    else if (code <= 127) hasSymbol = true;
    else hasNonAscii = true;
  }

  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSymbol) pool += 33;
  if (hasNonAscii) pool += 64;
  if (pool <= 1) return 0;

  const unique = new Set(chars).size;
  const diversity = unique / chars.length;
  let entropy = chars.length * Math.log2(pool) * (0.4 + 0.6 * diversity);

  if (chars.length >= 4) {
    let inc = true;
    let dec = true;
    for (let i = 1; i < chars.length; i++) {
      const diff = (chars[i]!.codePointAt(0) ?? 0) - (chars[i - 1]!.codePointAt(0) ?? 0);
      if (diff !== 1) inc = false;
      if (diff !== -1) dec = false;
    }
    if (inc || dec) {
      entropy = Math.min(entropy, 20);
    }
  }
  return Math.round(entropy * 10) / 10;
}

export interface PasswordStrengthBarProps {
  password: string;
  /** 可选直接传入由 zv-wasm 返回的权威熵值（如助记词模式） */
  entropyBitsOverride?: number;
}

export function PasswordStrengthBar({
  password,
  entropyBitsOverride,
}: PasswordStrengthBarProps) {
  const entropy =
    entropyBitsOverride !== undefined
      ? Math.round(entropyBitsOverride * 10) / 10
      : estimateUiPasswordEntropy(password);

  let label = '未输入';
  let color = 'var(--zv-border-strong)';
  let pct = 0;

  if (password.length > 0 || entropy > 0) {
    if (entropy < 40) {
      label = '极弱';
      color = 'var(--zv-danger)';
      pct = 24;
    } else if (entropy < 50) {
      label = '偏弱';
      color = 'var(--zv-warn)';
      pct = 45;
    } else if (entropy < 75) {
      label = '良好';
      color = 'var(--zv-accent)';
      pct = 72;
    } else {
      label = '极强';
      color = 'var(--zv-success)';
      pct = 100;
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
      <div
        style={{
          height: 5,
          borderRadius: 999,
          background: 'var(--zv-bg-subtle)',
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            height: '100%',
            width: `${pct}%`,
            background: color,
            borderRadius: 999,
            transition: 'width 0.2s ease, background 0.2s ease',
          }}
        />
      </div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          fontSize: 11.5,
          color: 'var(--zv-text-muted)',
        }}
      >
        <span>
          密码强度：<strong style={{ color }}>{label}</strong>
        </span>
        <span className="zv-mono">{entropy.toFixed(1)} bits</span>
      </div>
    </div>
  );
}
