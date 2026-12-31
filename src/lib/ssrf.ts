import { AsyncLocalStorage } from 'node:async_hooks';
import type { LookupAddress } from 'node:dns';
import { lookup as callbackLookup } from 'node:dns';
import dns from 'node:dns/promises';
import type { Agent, buildConnector as BuildConnector, Dispatcher } from 'undici';
import { isCloudflareWorkers } from './runtime';

type UndiciModule = typeof import('undici');
let cachedUndici: UndiciModule | null = null;

/**
 * 惰性加载 undici：仅在 Node.js / Docker 环境使用连接级 SSRF Agent 与 ProxyAgent；
 * Cloudflare Workers（workerd）下不引入 undici，出网直接走平台自带的 globalThis.fetch。
 */
function getUndici(): UndiciModule {
  if (!cachedUndici) {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    cachedUndici = require('undici') as UndiciModule;
  }
  return cachedUndici;
}

/** 去掉 URL.hostname 对 IPv6 附加的方括号（"[::1]" → "::1"） */
function stripBrackets(host: string): string {
  return host.trim().replace(/^\[+|\]+$/g, '');
}

/**
 * IPv4-mapped / IPv4-compatible IPv6 还原为点分十进制，命中不到时返回 null。
 * "::ffff:192.168.1.100" 与 "::ffff:c0a8:164" 都会归一化成 "192.168.1.100"，
 * 否则这类地址会绕过下面的私网规则被当成公网放行。
 */
function toIPv4(ip: string): string | null {
  const v = ip.replace(/^0:0:0:0:0:/i, '::'); // 全写形式
  const dotted = /^::(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(v);
  if (dotted) return dotted[1];
  const hex = /^::(?:ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(v);
  if (!hex) return null;
  const n = (((parseInt(hex[1], 16) << 16) | parseInt(hex[2], 16)) >>> 0);
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

/** 解析点分十进制 IPv4 为无符号 32 位整数，非法返回 null */
function parseIPv4(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255 || (part.length > 1 && part.startsWith('0'))) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

/**
 * 纯 JS CIDR 掩码表（替代 node:net BlockList，避免在 workerd 等精简运行时抛未实现异常）：
 * 覆盖 100.64–100.127（CGNAT）、0.0.0.0/8、fe80–febf（IPv6 链路本地）等全部保留/私有网段。
 */
const BLOCKED_IPV4_SUBNETS: ReadonlyArray<readonly [number, number]> = [
  [0x00000000, 0xff000000], // 0.0.0.0/8      当前网络
  [0x0a000000, 0xff000000], // 10.0.0.0/8     私有
  [0x64400000, 0xffc00000], // 100.64.0.0/10  CGNAT（100.64–100.127）
  [0x7f000000, 0xff000000], // 127.0.0.0/8    回环
  [0xa9fe0000, 0xffff0000], // 169.254.0.0/16 链路本地 / 云元数据
  [0xac100000, 0xfff00000], // 172.16.0.0/12  私有
  [0xc0000000, 0xffffff00], // 192.0.0.0/24   IETF 协议分配
  [0xc0a80000, 0xffff0000], // 192.168.0.0/16 私有
  [0xc6120000, 0xfffe0000], // 198.18.0.0/15  基准测试
  [0xe0000000, 0xf0000000], // 224.0.0.0/4    组播
  [0xf0000000, 0xf0000000], // 240.0.0.0/4    保留（含 255.255.255.255）
];

function isBlockedIPv4(ip: string): boolean {
  const addr = parseIPv4(ip);
  if (addr === null) return false;
  for (const [network, mask] of BLOCKED_IPV4_SUBNETS) {
    if (((addr & mask) >>> 0) === network) return true;
  }
  return false;
}

/** 解析 IPv6 为 8 个 16-bit 整数（支持 :: 压缩），非法返回 null */
function parseIPv6Groups(ip: string): number[] | null {
  const noZone = ip.split('%', 1)[0];
  const halves = noZone.split('::');
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIPv4(token);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(token)) return null;
        out.push(parseInt(token, 16));
      }
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parsePart(halves[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parsePart(halves[0]);
  const right = parsePart(halves[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedIPv6(ip: string): boolean {
  const groups = parseIPv6Groups(ip);
  if (!groups) return false;
  const allZeroPrefix = groups[0] === 0 && groups[1] === 0 && groups[2] === 0
    && groups[3] === 0 && groups[4] === 0 && groups[5] === 0 && groups[6] === 0;
  if (allZeroPrefix && (groups[7] === 0 || groups[7] === 1)) return true; // ::/128, ::1/128
  if ((groups[0] & 0xfe00) === 0xfc00) return true; // fc00::/7  唯一本地地址
  if ((groups[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 链路本地（fe80–febf）
  if ((groups[0] & 0xff00) === 0xff00) return true; // ff00::/8  组播
  return false;
}

function isBlockedIP(ip: string): boolean {
  if (ip.includes(':')) {
    // 全写 / 带前导零的 IPv6 先经 URL 归一化，再尝试还原 IPv4-mapped 形式
    let normalized = ip;
    try {
      normalized = stripBrackets(new URL(`http://[${ip}]/`).hostname);
    } catch { /* 非法 IPv6 仍交给纯 JS 解析判断 */ }
    const mapped = toIPv4(normalized);
    if (mapped) return isBlockedIPv4(mapped);
    return isBlockedIPv6(normalized);
  }
  return isBlockedIPv4(ip);
}

/** 判断 IP 是否为私有/回环/链路本地/保留地址（SSRF 防护） */
export function isPrivateIP(ip: string): boolean {
  return isBlockedIP(stripBrackets(ip.trim()));
}

const BLOCKED_HOSTNAMES = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1']);

/** URL 字面量校验：协议白名单 + 主机名/字面量 IP 黑名单 */
export function isValidProxyUrl(urlString: string): boolean {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const host = stripBrackets(parsed.hostname); // "[::1]" 也要能被黑名单命中
    if (BLOCKED_HOSTNAMES.has(host)) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
      if (isPrivateIP(host)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** DNS 解析后校验目标主机名是否解析到内网/保留地址 */
export async function isBlockedByDNS(urlString: string): Promise<boolean> {
  if (isCloudflareWorkers()) return false;
  try {
    const hostname = stripBrackets(new URL(urlString).hostname);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
      return isPrivateIP(hostname);
    }
    const result = await dns.lookup(hostname, { all: true });
    return result.some((r) => isPrivateIP(r.address));
  } catch {
    return false; // 解析失败不阻断，交给后续请求处理
  }
}

export type UpstreamVerdict = { ok: true } | { ok: false; reason: string };

/**
 * 出网请求的统一校验入口：字面量校验 + DNS 解析校验。
 *
 * 任何由用户输入驱动的服务端请求（采集站搜索/详情、代理转发）都必须先过这一关，
 * 否则服务器会变成内网探测跳板（/api/search 曾直接用用户传的 source.url 发请求）。
 */
export async function checkUpstreamAllowed(urlString: string): Promise<UpstreamVerdict> {
  if (!isValidProxyUrl(urlString)) {
    return { ok: false, reason: '目标地址不在允许范围内（仅支持公网 http/https）' };
  }
  if (await isBlockedByDNS(urlString)) {
    return { ok: false, reason: '目标地址解析到私有/保留网络' };
  }
  return { ok: true };
}

/** 直播场景是否放行内网地址（自建 IPTV）；由部署者显式开启 */
export function allowLivePrivate(): boolean {
  return process.env.LIVE_ALLOW_PRIVATE === '1';
}

/**
 * 直播地址专用校验：协议必须 http(s)，默认仍拒绝内网，但部署者可用
 * LIVE_ALLOW_PRIVATE=1 显式放行（自建 IPTV 常位于内网）。
 *
 * 与点播侧 checkUpstreamAllowed 的区别只在这一处开关：
 * 订阅/播放列表若沿用点播那把尺子，会静默过滤掉内网自建源。
 */
export async function checkLiveUrlAllowed(urlString: string): Promise<UpstreamVerdict> {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, reason: '直播地址仅支持 http/https 协议' };
    }
  } catch {
    return { ok: false, reason: '无效的直播地址' };
  }
  if (allowLivePrivate()) return { ok: true };
  return checkUpstreamAllowed(urlString);
}


export interface SSRFProtectionContext {
  active: boolean;
  allowPrivate?: boolean;
}

const ssrfStorage = new AsyncLocalStorage<SSRFProtectionContext>();

/**
 * 创建受连接级 SSRF / DNS Rebinding 防护的专用 undici Agent。
 *
 * 核心机制（解决 #941）：
 * 1. 独立 Dispatcher：避免复用全局或其他作用域的连接池，杜绝通过已有的 keep-alive socket 绕过连接层校验；
 * 2. 连接前检查：拦截目标为字面量私网 IP 及黑名单主机名（如 127.0.0.1、localhost）；
 * 3. 连接时 DNS 校验：通过 safeLookup（使用标准 callback 签名的 node:dns 接口）解析域名，
 *    只要解析结果包含任何私网/保留 IP，立即抛出 ERR_SSRF_BLOCKED 中断连接，杜绝 DNS Rebinding TOCTOU 绕过；
 * 4. 禁用连接保活：使用完毕即释放连接，不留复用窗口。
 */
export function createSSRFAgent(options: { allowPrivate?: boolean } = {}): Agent {
  if (isCloudflareWorkers()) {
    throw new Error('createSSRFAgent is not supported in Cloudflare Workers');
  }
  const { Agent, buildConnector } = getUndici();
  const { allowPrivate = false } = options;

  function safeLookup(
    hostname: string,
    opts: unknown,
    cb: (err: NodeJS.ErrnoException | null, address?: string | LookupAddress[], family?: number) => void
  ): void {
    const cleanHost = stripBrackets(hostname);
    if (!allowPrivate && BLOCKED_HOSTNAMES.has(cleanHost.toLowerCase())) {
      const blockErr = Object.assign(new Error(`目标主机名在黑名单中 (${hostname})`), {
        code: 'ERR_SSRF_BLOCKED',
      });
      return cb(blockErr, '');
    }

    callbackLookup(cleanHost, { all: true }, (err, addresses) => {
      if (err) return cb(err, '');
      const list = Array.isArray(addresses) ? addresses : [];
      if (list.length === 0) {
        return cb(new Error(`未找到主机地址: ${hostname}`), '');
      }
      if (!allowPrivate) {
        for (const item of list) {
          if (isPrivateIP(item.address)) {
            const blockErr = Object.assign(new Error(`目标地址解析到私有/保留网络 (${item.address})`), {
              code: 'ERR_SSRF_BLOCKED',
            });
            return cb(blockErr, '');
          }
        }
      }

      const wantAll = opts && typeof opts === 'object' && (opts as { all?: boolean }).all;
      if (wantAll) {
        cb(null, list);
      } else {
        cb(null, list[0].address, list[0].family);
      }
    });
  }

  const baseConnector = buildConnector({
    lookup: safeLookup as unknown as (hostname: string, options: import('node:dns').LookupOptions, callback: (err: NodeJS.ErrnoException | null, address: string | import('node:dns').LookupAddress[], family?: number) => void) => void,
  });

  function ssrfConnect(opts: BuildConnector.Options, cb: BuildConnector.Callback) {
    const cleanHost = stripBrackets(opts.hostname || '');
    if (!allowPrivate) {
      if (BLOCKED_HOSTNAMES.has(cleanHost.toLowerCase())) {
        const blockErr = Object.assign(new Error(`目标主机名在黑名单中 (${cleanHost})`), {
          code: 'ERR_SSRF_BLOCKED',
        });
        return cb(blockErr, null);
      }
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleanHost) || cleanHost.includes(':')) {
        if (isPrivateIP(cleanHost)) {
          const blockErr = Object.assign(new Error(`目标地址属于私有/保留网络 (${cleanHost})`), {
            code: 'ERR_SSRF_BLOCKED',
          });
          return cb(blockErr, null);
        }
      }
    }
    return baseConnector(opts, cb);
  }

  return new Agent({
    connect: ssrfConnect,
    pipelining: 0,
    keepAliveTimeout: 1,
    keepAliveMaxTimeout: 1,
  });
}

/**
 * 读取部署者显式配置的出网代理地址；未配置返回 null。
 *
 * 只认 HTTPS_PROXY / https_proxy / HTTP_PROXY / http_proxy。macOS 的系统代理
 * 设置（networksetup）不会被 Node/undici 继承，必须通过环境变量显式告知应用，
 * 否则应用仍然直连，表现为「curl 走代理能通、应用里 403/超时」。
 */
export function getUpstreamProxyUrl(): string | null {
  const raw =
    process.env.HTTPS_PROXY ??
    process.env.https_proxy ??
    process.env.HTTP_PROXY ??
    process.env.http_proxy;
  if (!raw) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  return parsed.href;
}

/** 目标主机是否命中 NO_PROXY / no_proxy（命中则直连，不走代理） */
export function isNoProxyHost(hostname: string): boolean {
  const raw = process.env.NO_PROXY ?? process.env.no_proxy;
  if (!raw) return false;
  const host = stripBrackets(hostname).toLowerCase();
  for (const entry of raw.split(/[,\s]+/)) {
    const item = entry.trim().toLowerCase();
    if (!item) continue;
    if (item === '*') return true;
    const bare = item.startsWith('.') ? item.slice(1) : item;
    if (host === bare || host.endsWith(`.${bare}`)) return true;
  }
  return false;
}

/** 从 fetch 入参里取出目标 URL（string / URL / Request 三种形态） */
function requestTargetUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.href;
  return (input as Request).url ?? '';
}

/**
 * 创建出网 dispatcher：配置了代理且目标未命中 NO_PROXY 时走 ProxyAgent，
 * 否则走连接级 SSRF Agent。
 *
 * 走代理时连接层 SSRF 校验（safeLookup / ssrfConnect）不再生效——TCP 连接由
 * 代理建立、目标域名也由代理解析。应用层校验（isValidProxyUrl + isBlockedByDNS）
 * 在每次请求前仍然执行，内网/保留地址目标依旧会被拦下。
 */
export function createUpstreamDispatcher(
  options: { allowPrivate?: boolean; url?: string } = {}
): Dispatcher {
  if (isCloudflareWorkers()) {
    throw new Error('createUpstreamDispatcher is not supported in Cloudflare Workers');
  }
  const { ProxyAgent } = getUndici();
  const proxyUrl = getUpstreamProxyUrl();
  if (proxyUrl) {
    let targetHost = '';
    try {
      targetHost = new URL(options.url ?? '').hostname;
    } catch {
      targetHost = '';
    }
    if (!targetHost || !isNoProxyHost(targetHost)) {
      return new ProxyAgent({ uri: proxyUrl });
    }
  }
  return createSSRFAgent({ allowPrivate: options.allowPrivate });
}

const GLOBAL_FETCH_WRAPPED = Symbol.for('libretv.ssrf.fetch.wrapped');

/**
 * 安装安全的 fetch SSRF 防护包装器。
 * 仅在 runWithSSRFProtection 激活的作用域内生效，自动注入安全专用的 Agent，
 * 不影响外部全局网络通信，杜绝 monkey-patch net.Socket.prototype 造成的全局副作用。
 *
 * 受保护的那一路必须用**依赖自带的 undici 的 fetch** 发请求，不能把我们的 Agent
 * 当 dispatcher 交给运行时内置 fetch：dispatcher 与 fetch 分属两个 undici 副本时，
 * 接口并不保证兼容。实测（issue #984）：
 * - Node 22 / 24：内置 undici 与 undici@6 同代，能接受，请求正常出网；
 * - Node 26：内置 undici 已换到 7.x，对 6.x dispatcher 递进来的 handler 校验
 *   `onError` 不通过，在建立连接之前就同步抛 `TypeError: fetch failed`
 *   （cause: `InvalidArgumentError: invalid onError method`，耗时 11ms、请求根本没出网），
 *   表现得像「网络挂了」。连不带自定义 connector 的裸 `new Agent()` 也一样失败，
 *   说明与我们的 safeLookup 无关，纯粹是跨副本不兼容。
 * 用同一份 undici 的 fetch 之后，运行时内置 undici 怎么换代都影响不到这里。
 */
export function installFetchSSRFProtection(): void {
  if (isCloudflareWorkers()) return;
  const g = globalThis as unknown as Record<symbol, boolean>;
  if (g[GLOBAL_FETCH_WRAPPED]) return;
  g[GLOBAL_FETCH_WRAPPED] = true;

  const originalFetch = globalThis.fetch;

  globalThis.fetch = async function ssrfProtectedFetch(
    input: RequestInfo | URL,
    init?: RequestInit & { dispatcher?: unknown }
  ): Promise<Response> {
    const ctx = ssrfStorage.getStore();
    if (!ctx || !ctx.active) {
      return originalFetch(input, init);
    }

    const { fetch: undiciFetch } = getUndici();
    // 在受保护作用域内，如果未提供专属 dispatcher，自动注入安全专用的 Agent
    const agent = createUpstreamDispatcher({
      allowPrivate: ctx.allowPrivate,
      url: requestTargetUrl(input),
    });
    try {
      // input/init 走 undici 自己的重载签名：DOM 的 Request 类型与 undici 的
      // Request 类型在 duplex 上要求不同，直接传会报类型不兼容，这里只是同族对象互转
      const res = await undiciFetch(input as Parameters<typeof undiciFetch>[0], {
        ...(init as object),
        dispatcher: agent,
      });
      // 收到响应后优雅计划关闭 Agent，避免连接池跨请求保留
      agent.close().catch(() => {});
      return res as unknown as Response;
    } catch (err) {
      agent.destroy().catch(() => {});
      throw err;
    }
  };
}

// 兼容别名
export const installConnectionSSRFProtection = installFetchSSRFProtection;

// 模块加载时自动安装防护
installFetchSSRFProtection();

/**
 * 在受连接级 SSRF / DNS Rebinding 防护的作用域中执行异步请求
 */
export function runWithSSRFProtection<T>(
  options: { allowPrivate?: boolean } = {},
  fn: () => Promise<T>
): Promise<T> {
  if (isCloudflareWorkers()) {
    return fn();
  }
  return ssrfStorage.run({ active: true, allowPrivate: options.allowPrivate }, fn);
}
