import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { build, createLogger } from 'vite';
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { CSP } from '../vite.config';

const root = path.resolve(import.meta.dirname, '..');
let outDir: string;
const warnings: string[] = [];

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((f) => {
    const p = path.join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

beforeAll(async () => {
  outDir = mkdtempSync(path.join(tmpdir(), 'pqverify-playground-'));
  const logger = createLogger('warn');
  const warn = logger.warn.bind(logger);
  logger.warn = (msg, opts) => {
    warnings.push(msg);
    warn(msg, opts);
  };
  logger.warnOnce = logger.warn;
  await build({ root, configFile: path.join(root, 'vite.config.ts'), logLevel: 'warn', customLogger: logger, build: { outDir, emptyOutDir: true } });
}, 120_000);

afterAll(() => rmSync(outDir, { recursive: true, force: true }));

describe('production build is offline and locked down', () => {
  test('builds with zero warnings', () => {
    expect(warnings).toEqual([]);
  });

  test('CSP forbids every network connection and third-party origin', () => {
    expect(CSP).toContain("connect-src 'none'");
    expect(CSP).toContain("default-src 'none'");
    expect(CSP).not.toMatch(/https?:|\*|unsafe-inline|unsafe-eval/);
  });

  test('index.html carries the CSP meta tag first and loads only relative assets', () => {
    const html = readFileSync(path.join(outDir, 'index.html'), 'utf8');
    const meta = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)"/);
    expect(meta?.[1].replaceAll('&#39;', "'")).toBe(CSP);
    expect(html.indexOf('Content-Security-Policy')).toBeLessThan(html.indexOf('<script'));
    const refs = [...html.matchAll(/(?:src|href)="([^"]+)"/g)].map((m) => m[1]);
    expect(refs.length).toBeGreaterThan(0);
    for (const r of refs) expect(r.startsWith('./')).toBe(true);
    expect(html).not.toMatch(/<script>(?!<\/script>)/); // no inline scripts
  });

  test('no external fonts, stylesheets or imports in the CSS', () => {
    const css = walk(outDir).filter((f) => f.endsWith('.css'));
    expect(css.length).toBeGreaterThan(0);
    for (const f of css) {
      const text = readFileSync(f, 'utf8');
      expect(text).not.toMatch(/@import\s+url\(\s*["']?https?:/i);
      expect(text).not.toMatch(/url\(\s*["']?(https?:)?\/\//i);
      expect(text).not.toMatch(/fonts\.(googleapis|gstatic)\.com/);
    }
  });

  test('bundled JavaScript makes no network calls', () => {
    const js = walk(outDir).filter((f) => f.endsWith('.js'));
    expect(js.length).toBeGreaterThan(0);
    for (const f of js) {
      const text = readFileSync(f, 'utf8');
      expect(text).not.toMatch(/\bfetch\s*\(/);
      expect(text).not.toMatch(/\bnew\s+(XMLHttpRequest|WebSocket|EventSource)\b/);
      expect(text).not.toMatch(/sendBeacon/);
      expect(text).not.toMatch(/generativelanguage|@google\/genai|GEMINI_API_KEY/);
    }
  });

  test('source tree has no external CDN or API references', () => {
    const src = walk(path.join(root, 'src')).filter((f) => /\.(tsx?|css)$/.test(f));
    for (const f of src) {
      const text = readFileSync(f, 'utf8');
      expect(text, f).not.toMatch(/fonts\.googleapis|cdn\.|unpkg|jsdelivr|process\.env|import\.meta\.env\.VITE_/);
    }
    const html = readFileSync(path.join(root, 'index.html'), 'utf8');
    expect(html).not.toMatch(/https?:\/\//);
  });
});
