import { describe, expect, test } from 'bun:test';
import {
  isDomainExcluded,
  normalizeExcludedDomain,
} from '../src/background/security.js';

describe('排除域名黑名单匹配与规范化', () => {
  test('正确规范化 URL、大写、通配符与端口号输入', () => {
    expect(normalizeExcludedDomain('  https://Login.Bank.COM:8443/signin?a=1 ')).toBe('login.bank.com');
    expect(normalizeExcludedDomain('*.corp.internal')).toBe('corp.internal');
    expect(normalizeExcludedDomain('Example.org.')).toBe('example.org');
    expect(normalizeExcludedDomain('   ')).toBeNull();
    expect(normalizeExcludedDomain('bad domain.com')).toBeNull();
  });

  test('按点边界匹配主域及子域，防止相似域名误杀', () => {
    const blacklist = ['bank.com', 'internal.corp'];

    expect(isDomainExcluded('https://bank.com/login', blacklist)).toBe(true);
    expect(isDomainExcluded('https://auth.bank.com/oauth', blacklist)).toBe(true);
    expect(isDomainExcluded('https://a.b.internal.corp/app', blacklist)).toBe(true);

    // 相似后缀绝不误判
    expect(isDomainExcluded('https://notbank.com/login', blacklist)).toBe(false);
    expect(isDomainExcluded('https://bank.com.evil.org/login', blacklist)).toBe(false);
    expect(isDomainExcluded('https://corp/login', blacklist)).toBe(false);
  });
});
