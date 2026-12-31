/**
 * 检测当前是否运行在 Cloudflare Workers（workerd）运行时。
 * 用于在 workerd 与 Node.js / Docker 之间安全切换底层实现：
 * - workerd 下没有原始 TCP/DNS socket，出网直接走平台自带的 globalThis.fetch；
 * - Node.js / Docker 下继续保留 undici + node:dns 的连接级 SSRF 防护与代理支持。
 */
export function isCloudflareWorkers(): boolean {
  if (typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers') {
    return true;
  }
  if (typeof (globalThis as { WebSocketPair?: unknown }).WebSocketPair !== 'undefined') {
    return true;
  }
  return false;
}
