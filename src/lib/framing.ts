// Byte-level breakdown of M' (what both halves sign) and of the string that
// ML-DSA's internal routine signs (FIPS 204 Algorithms 2 and 4), called M'' here.

import { sha512 } from '@noble/hashes/sha2.js';
import { buildSignedMessage, CONTEXT_MAX, CONTEXT_MIN, DOMAIN_TAG, MODE_BYTE, concatBytes, utf8Bytes, type Mode } from '../pqverify/encoding';
import { getSuite, MODES } from '../pqverify/suites';
import { ERRORS, type ErrorCode } from '../pqverify/verify';

/** DER encoding of OID 2.16.840.1.101.3.4.2.3 (id-sha512), as embedded by HashML-DSA. */
export const DER_OID_SHA512 = Uint8Array.of(0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03);

export type SegmentKind = 'domain' | 'suite' | 'mode' | 'context' | 'body' | 'oid' | 'digest' | 'fips';

export interface Segment {
  label: string;
  kind: SegmentKind;
  offset: number;
  bytes: Uint8Array;
}

export type Framing =
  | { ok: false; error: ErrorCode; reason: string }
  | {
      ok: true;
      mode: Mode;
      mPrime: Uint8Array;
      mPrimeSegments: Segment[];
      /** SHA-512(M'): the digest HashML-DSA embeds (prehash only). */
      digest: Uint8Array | null;
      /** SHA-512(message): the most common interop bug passes this instead of SHA-512(M'). */
      wrongDigest: Uint8Array | null;
      mDoublePrime: Uint8Array;
      mDoublePrimeSegments: Segment[];
    };

function layout(parts: Array<Omit<Segment, 'offset'>>): Segment[] {
  let offset = 0;
  return parts.map((p) => {
    const seg = { ...p, offset };
    offset += p.bytes.length;
    return seg;
  });
}

/**
 * Explain the framing for the given inputs. Mirrors the verifier: if the suite,
 * mode or context would be rejected, M' is never built and the matching code is returned.
 */
export function explainFraming(suiteId: string, mode: string, context: Uint8Array, message: Uint8Array): Framing {
  const suite = typeof suiteId === 'string' ? getSuite(suiteId) : null;
  if (!suite) return { ok: false, error: ERRORS.SUITE, reason: `"${String(suiteId)}" is not a pqverify-v1 suite id, so M' is never built.` };
  if (typeof mode !== 'string' || !MODES.includes(mode as Mode)) return { ok: false, error: ERRORS.MODE, reason: `Mode "${String(mode)}" is neither "pure" nor "prehash".` };
  if (!(context instanceof Uint8Array) || !(message instanceof Uint8Array)) {
    return { ok: false, error: ERRORS.INPUT_TYPE, reason: 'Context and message must be Uint8Array byte buffers.' };
  }
  if (context.length < CONTEXT_MIN || context.length > CONTEXT_MAX) {
    return { ok: false, error: ERRORS.CONTEXT, reason: `Context is ${context.length} bytes; it must be 1 to 255 bytes.` };
  }
  const m = mode as Mode;
  const suiteBytes = utf8Bytes(suite.id);
  const body = m === 'prehash' ? sha512(message) : message;
  const mPrimeSegments = layout([
    { label: `"${DOMAIN_TAG}"`, kind: 'domain', bytes: utf8Bytes(DOMAIN_TAG) },
    { label: 'separator 0x00', kind: 'domain', bytes: Uint8Array.of(0x00) },
    { label: 'u8(len(suite_id))', kind: 'suite', bytes: Uint8Array.of(suiteBytes.length) },
    { label: 'suite_id', kind: 'suite', bytes: suiteBytes },
    { label: `u8(mode) = ${m}`, kind: 'mode', bytes: Uint8Array.of(MODE_BYTE[m]) },
    { label: 'u8(len(context))', kind: 'context', bytes: Uint8Array.of(context.length) },
    { label: 'context', kind: 'context', bytes: context },
    { label: m === 'prehash' ? 'body = SHA-512(message)' : 'body = message', kind: 'body', bytes: body },
  ]);
  const mPrime = concatBytes(...mPrimeSegments.map((s) => s.bytes));
  // Defensive: the breakdown must be exactly what the verifier signs.
  const reference = buildSignedMessage(suite.id, m, context, message);
  if (reference.length !== mPrime.length || reference.some((b, i) => b !== mPrime[i])) {
    throw new Error("framing breakdown diverged from buildSignedMessage");
  }

  const digest = m === 'prehash' ? sha512(mPrime) : null;
  const mDoublePrimeSegments =
    m === 'prehash'
      ? layout([
          { label: 'FIPS 204 domain 0x01 (HashML-DSA)', kind: 'fips', bytes: Uint8Array.of(0x01) },
          { label: 'u8(len(context))', kind: 'context', bytes: Uint8Array.of(context.length) },
          { label: 'context', kind: 'context', bytes: context },
          { label: 'OID id-sha512 (DER)', kind: 'oid', bytes: DER_OID_SHA512 },
          { label: "SHA-512(M')", kind: 'digest', bytes: digest! },
        ])
      : layout([
          { label: 'FIPS 204 domain 0x00 (pure ML-DSA)', kind: 'fips', bytes: Uint8Array.of(0x00) },
          { label: 'u8(len(context))', kind: 'context', bytes: Uint8Array.of(context.length) },
          { label: 'context', kind: 'context', bytes: context },
          { label: "M'", kind: 'body', bytes: mPrime },
        ]);
  return {
    ok: true,
    mode: m,
    mPrime,
    mPrimeSegments,
    digest,
    wrongDigest: m === 'prehash' ? sha512(message) : null,
    mDoublePrime: concatBytes(...mDoublePrimeSegments.map((s) => s.bytes)),
    mDoublePrimeSegments,
  };
}

/** Known answer from the pqverify README: secp256k1+ml-dsa-87, prehash, context "test/v1", message "hello". */
export const README_KAT = {
  suite: 'pqverify-v1/secp256k1+ml-dsa-87',
  mode: 'prehash' as Mode,
  context: 'test/v1',
  message: 'hello',
  mPrimeHex:
    '50515645524946592d5631001f70717665726966792d76312f736563703235366b312b6d6c2d6473612d38370107746573742f7631' +
    '9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043',
  digestHex:
    'f35d613d3e1f0959bd90bee1ba03c6823be16571c6bbf28c15e1fa7043c487c4b039440ba3cf2892608b387bb6cf2d165d5fd355e253e76f797079a620c3bcc5',
} as const;
