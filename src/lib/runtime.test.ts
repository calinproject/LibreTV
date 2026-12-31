import { afterEach, describe, expect, it, vi } from 'vitest';
import { isCloudflareWorkers } from './runtime';
import {
  createSSRFAgent,
  createUpstreamDispatcher,
  isBlockedByDNS,
  isPrivateIP,
  runWithSSRFProtection,
} from './ssrf';

describe('isCloudflareWorkers', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('Node.js 环境下返回 false', () => {
    expect(isCloudflareWorkers()).toBe(false);
  });

  it('navigator.userAgent 为 Cloudflare-Workers 时返回 true', () => {
    vi.stubGlobal('navigator', { userAgent: 'Cloudflare-Workers' });
    expect(isCloudflareWorkers()).toBe(true);
  });

  it('存在全局 WebSocketPair 时返回 true', () => {
    vi.stubGlobal('WebSocketPair', function WebSocketPair() {});
    expect(isCloudflareWorkers()).toBe(true);
  });
});

describe('Cloudflare Workers 运行时降级分支', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('workerd 下 isBlockedByDNS 直接返回 false，不依赖 node:dns', async () => {
    vi.stubGlobal('navigator', { userAgent: 'Cloudflare-Workers' });
    await expect(isBlockedByDNS('https://example.com/api')).resolves.toBe(false);
  });

  it('workerd 下 runWithSSRFProtection 直接透传执行且不加载 undici', async () => {
    vi.stubGlobal('navigator', { userAgent: 'Cloudflare-Workers' });
    const value = await runWithSSRFProtection({ allowPrivate: false }, async () => 'ok');
    expect(value).toBe('ok');
  });

  it('workerd 下 createSSRFAgent 与 createUpstreamDispatcher 明确拒绝调用', () => {
    vi.stubGlobal('navigator', { userAgent: 'Cloudflare-Workers' });
    expect(() => createSSRFAgent()).toThrow(/Cloudflare Workers/);
    expect(() => createUpstreamDispatcher()).toThrow(/Cloudflare Workers/);
  });

  it('纯 JS CIDR 判定仍能正确拦截 IPv4/IPv6 私有网段与映射地址', () => {
    expect(isPrivateIP('192.168.0.1')).toBe(true);
    expect(isPrivateIP('172.16.0.1')).toBe(true);
    expect(isPrivateIP('172.32.0.1')).toBe(false);
    expect(isPrivateIP('::ffff:10.0.0.1')).toBe(true);
    expect(isPrivateIP('8.8.8.8')).toBe(false);
  });
});
