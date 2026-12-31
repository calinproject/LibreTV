import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { getEnvSources } from './env-sources';

const KEY = 'DEFAULT_SOURCES';
const original = process.env[KEY];

afterEach(() => {
  if (original === undefined) delete process.env[KEY];
  else process.env[KEY] = original;
  vi.restoreAllMocks();
});

/** 剥除 JSONC 行/块注释与尾随逗号，便于在单测中直接校验 wrangler.jsonc */
function parseJsonc(raw: string): Record<string, unknown> {
  const withoutStringsAndComments = raw.replace(
    /"(?:\\.|[^"\\])*"|\/\/[^\n]*|\/\*[\s\S]*?\*\//g,
    (m) => (m.startsWith('"') ? m : '')
  );
  const cleaned = withoutStringsAndComments.replace(/,\s*([}\]])/g, '$1');
  return JSON.parse(cleaned) as Record<string, unknown>;
}

describe('getEnvSources', () => {
  it('未配置或为空白时返回空数组', () => {
    delete process.env[KEY];
    expect(getEnvSources()).toEqual([]);
    for (const v of ['', '   ']) {
      process.env[KEY] = v;
      expect(getEnvSources()).toEqual([]);
    }
  });

  it('正常解析合法 JSON 数组并规范化字段', () => {
    process.env[KEY] = JSON.stringify([
      { name: ' 测试源 ', url: 'https://example.com/api.php/provide/vod/', detail: ' https://example.com ' },
      { name: '成人源', url: 'http://adult.example.com/vod', isAdult: true },
    ]);
    expect(getEnvSources()).toEqual([
      {
        key: 'env_0',
        name: '测试源',
        url: 'https://example.com/api.php/provide/vod',
        detail: 'https://example.com',
        isAdult: false,
      },
      {
        key: 'env_1',
        name: '成人源',
        url: 'http://adult.example.com/vod',
        detail: undefined,
        isAdult: true,
      },
    ]);
  });

  it('非法配置告警并整体忽略', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    for (const bad of ['not-json', '{}', '[{"name":"","url":"https://a.com"}]', '[{"name":"x","url":"ftp://a.com"}]']) {
      process.env[KEY] = bad;
      expect(getEnvSources()).toEqual([]);
    }
    expect(warn).toHaveBeenCalledTimes(4);
  });

  it('wrangler.jsonc 中预置的 DEFAULT_SOURCES 为合法 JSON 字符串且可被完整解析', () => {
    const raw = fs.readFileSync(path.join(process.cwd(), 'wrangler.jsonc'), 'utf8');
    const config = parseJsonc(raw);
    const vars = config.vars as Record<string, unknown> | undefined;
    expect(typeof vars?.DEFAULT_SOURCES).toBe('string');

    process.env[KEY] = vars?.DEFAULT_SOURCES as string;
    const sources = getEnvSources();
    expect(sources.length).toBeGreaterThan(0);
    for (const s of sources) {
      expect(s.key).toMatch(/^env_\d+$/);
      expect(s.name.length).toBeGreaterThan(0);
      expect(s.url).toMatch(/^https?:\/\//);
    }
  });
});
