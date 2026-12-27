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
  if (typeof str !== 'string') throw new TypeError('expected string');
  return utf8.encode(str);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) {
    if (!(p instanceof Uint8Array)) throw new TypeError('expected Uint8Array');
    total += p.length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x57;
  return -1;
}

/** Strict hex, exactly as the vector format uses it: lowercase, even length, no prefix. */
export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== 'string' || (hex.length & 1) !== 0) {
    throw new TypeError('expected lowercase, even-length hex string');
  }
  const len = hex.length >>> 1;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    const hi = hexNibble(hex.charCodeAt(i * 2));
    const lo = hexNibble(hex.charCodeAt(i * 2 + 1));
    if ((hi | lo) < 0) {
      throw new TypeError('expected lowercase, even-length hex string');
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('expected Uint8Array');
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function bytesToBigIntBE(bytes: Uint8Array): bigint {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('expected Uint8Array');
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

export function bytesToBigIntLE(bytes: Uint8Array): bigint {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('expected Uint8Array');
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

export function bigIntToBytes(n: bigint, len: number, littleEndian: boolean): Uint8Array {
  if (typeof n !== 'bigint' || n < 0n) throw new RangeError('n must be a non-negative bigint');
  if (!Number.isInteger(len) || len < 0) throw new RangeError('len must be a non-negative integer');
  if (n >= 1n << BigInt(len * 8)) throw new RangeError(`value exceeds ${len} bytes`);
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
