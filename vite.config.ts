/// <reference types="vitest/config" />
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';
import { defineConfig, type Plugin } from 'vite';

/**
 * Content Security Policy for the production build. The playground makes no
 * network requests at all: connect-src is 'none', and every script, style and
 * font comes from the page's own origin. The dev server needs inline scripts
 * and a websocket for HMR, so the policy is injected at build time only.
 */
export const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

export function cspPlugin(): Plugin {
  return {
    name: 'pqverify-build-csp',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler: () => [
        {
          tag: 'meta',
          attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP },
          injectTo: 'head-prepend',
        },
      ],
    },
  };
}

export default defineConfig({
  // Relative base so dist/ works from any path (GitHub Pages subfolder, IPFS, file share).
  base: './',
  plugins: [react(), tailwindcss(), cspPlugin()],
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, 'src'),
    },
  },
  build: {
    // The 79 published vectors (about 1 MB of hex) are bundled on purpose, because the
    // CSP forbids fetching them at runtime. Raise the limit so that chunk is not flagged.
    chunkSizeWarningLimit: 1600,
    // The modulepreload polyfill calls fetch(); the app is a single chunk and needs no preloading.
    modulePreload: { polyfill: false },
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.{ts,tsx}'],
    setupFiles: ['tests/setup.ts'],
    testTimeout: 60_000,
  },
});
