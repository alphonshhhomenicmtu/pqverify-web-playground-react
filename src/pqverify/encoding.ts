// Byte helpers and the pqverify-v1 message encoding.
// TypeScript port of pqverify v0.1.0 `src/encoding.js`. Keep the two in sync:
// tests/vectors.test.ts runs all 79 published vectors through this port.

import { sha512 } from '@noble/hashes/sha2.js';

export const DOMAIN_TAG = 'PQVERIFY-V1';
export const MODE_BYTE = Object.freeze({ pure: 0x00, prehash: 0x01 } as const);
export const CONTEXT_MIN = 1;
export const CONTEXT_MAX = 255; // FIPS 204 caps ctx at 255 bytes; pqverify reuses the same bound.

export type Mode = keyof typeof MODE_BYTE;

const utf8 = new TextEncoder();

export function utf8Bytes(str: string): Uint8Array {
  return utf8.encode(str);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const HEX_RE = /^(?:[0-9a-f]{2})*$/;

/** Strict hex, exactly as the vector format uses it: lowercase, even length, no prefix. */
export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== 'string' || !HEX_RE.test(hex)) {
    throw new TypeError('expected lowercase, even-length hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

export function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

export function bigIntToBytes(n: bigint, len: number, littleEndian: boolean): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[littleEndian ? i : len - 1 - i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

/**
 * Build the domain-separated message M' that both components sign.
 *
 *   M' = "PQVERIFY-V1" || 0x00
 *        || u8(len(suite_id)) || suite_id
 *        || u8(mode)                    0x00 = pure, 0x01 = prehash
 *        || u8(len(ctx)) || ctx
 *        || body                        payload (pure) or SHA-512(payload) (prehash)
 *
 * Callers must validate suite, mode and context first; this function assumes valid input.
 */
export function buildSignedMessage(suiteId: string, mode: Mode, context: Uint8Array, payload: Uint8Array): Uint8Array {
  if (typeof suiteId !== 'string') throw new TypeError('suiteId must be a string');
  const suite = utf8Bytes(suiteId);
  if (suite.length < 1 || suite.length > 255) throw new RangeError('suiteId UTF-8 length must be 1..255 bytes');
  if (!Object.prototype.hasOwnProperty.call(MODE_BYTE, mode)) {
    throw new TypeError(`unknown mode: ${String(mode)}`);
  }
  if (!(context instanceof Uint8Array)) throw new TypeError('context must be a Uint8Array');
  if (context.length < CONTEXT_MIN || context.length > CONTEXT_MAX) {
    throw new RangeError(`context length must be ${CONTEXT_MIN}..${CONTEXT_MAX} bytes`);
  }
  if (!(payload instanceof Uint8Array)) throw new TypeError('payload must be a Uint8Array');
  const body = mode === 'prehash' ? sha512(payload) : payload;
  return concatBytes(
    utf8Bytes(DOMAIN_TAG),
    Uint8Array.of(0x00, suite.length),
    suite,
    Uint8Array.of(MODE_BYTE[mode], context.length),
    context,
    body,
  );
}
