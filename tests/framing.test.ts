import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { describe, expect, test } from 'vitest';
import { DER_OID_SHA512, explainFraming, README_KAT } from '../src/lib/framing';
import { buildSignedMessage, bytesToHex, concatBytes, utf8Bytes } from '../src/pqverify/encoding';
import { keygen, signHybrid } from '../src/pqverify/sign';
import { ERRORS, verifyHybrid } from '../src/pqverify/verify';

const ED = 'pqverify-v1/ed25519+ml-dsa-65';
const K1 = 'pqverify-v1/secp256k1+ml-dsa-87';
const ctx = utf8Bytes('test/v1');
const msg = utf8Bytes('hello');

describe("M' framing", () => {
  test('README known answer: secp256k1+ml-dsa-87, prehash, "test/v1", "hello"', () => {
    const f = explainFraming(README_KAT.suite, README_KAT.mode, utf8Bytes(README_KAT.context), utf8Bytes(README_KAT.message));
    if (!f.ok) throw new Error('framing rejected');
    expect(bytesToHex(f.mPrime)).toBe(README_KAT.mPrimeHex);
    expect(bytesToHex(f.digest!)).toBe(README_KAT.digestHex);
  });

  test('segment layout is exact for pure mode', () => {
    const f = explainFraming(ED, 'pure', ctx, msg);
    if (!f.ok) throw new Error('framing rejected');
    const hex = f.mPrimeSegments.map((s) => bytesToHex(s.bytes));
    expect(hex).toEqual([
      bytesToHex(utf8Bytes('PQVERIFY-V1')),
      '00',
      (ED.length).toString(16).padStart(2, '0'),
      bytesToHex(utf8Bytes(ED)),
      '00',
      '07',
      bytesToHex(ctx),
      bytesToHex(msg),
    ]);
    // offsets are contiguous and cover all of M'
    let off = 0;
    for (const s of f.mPrimeSegments) {
      expect(s.offset).toBe(off);
      off += s.bytes.length;
    }
    expect(off).toBe(f.mPrime.length);
    expect(f.mPrime).toEqual(buildSignedMessage(ED, 'pure', ctx, msg));
  });

  test('prehash body is SHA-512(message) and mode byte is 0x01', () => {
    const f = explainFraming(K1, 'prehash', ctx, msg);
    if (!f.ok) throw new Error('framing rejected');
    const body = f.mPrimeSegments.at(-1)!;
    expect(body.bytes).toEqual(sha512(msg));
    expect(f.mPrimeSegments.find((s) => s.kind === 'mode')!.bytes).toEqual(Uint8Array.of(0x01));
  });

  test("HashML-DSA M'' = 0x01 || len || ctx || OID(SHA-512) || SHA-512(M') and verifies via the FIPS 204 internal interface", () => {
    const f = explainFraming(K1, 'prehash', ctx, msg);
    if (!f.ok) throw new Error('framing rejected');
    expect(f.mDoublePrime).toEqual(concatBytes(Uint8Array.of(0x01, ctx.length), ctx, DER_OID_SHA512, sha512(f.mPrime)));
    // The double-hash pitfall: SHA-512(message) is NOT what gets embedded.
    expect(bytesToHex(f.wrongDigest!)).not.toBe(bytesToHex(f.digest!));

    const keys = keygen(K1, new Uint8Array(32).fill(0x42));
    const sig = signHybrid(keys, 'prehash', ctx, msg);
    const pqSig = sig.subarray(64);
    expect(ml_dsa87.internal.verify(pqSig, f.mDoublePrime, keys.pqPublic)).toBe(true);
    const wrong = concatBytes(Uint8Array.of(0x01, ctx.length), ctx, DER_OID_SHA512, f.wrongDigest!);
    expect(ml_dsa87.internal.verify(pqSig, wrong, keys.pqPublic)).toBe(false);
  });

  test("pure M'' = 0x00 || len || ctx || M'", () => {
    const f = explainFraming(ED, 'pure', ctx, msg);
    if (!f.ok) throw new Error('framing rejected');
    expect(f.mDoublePrime).toEqual(concatBytes(Uint8Array.of(0x00, ctx.length), ctx, f.mPrime));
    expect(f.digest).toBeNull();
  });

  test('framing refuses exactly what the verifier refuses, with the same code', () => {
    const cases: Array<[string, string, Uint8Array, string]> = [
      ['pqverify-v1/ed25519+ml-dsa-44', 'pure', ctx, ERRORS.SUITE],
      [ED, 'hashed', ctx, ERRORS.MODE],
      [ED, 'pure', new Uint8Array(0), ERRORS.CONTEXT],
      [ED, 'pure', new Uint8Array(256), ERRORS.CONTEXT],
    ];
    for (const [suite, mode, c, code] of cases) {
      const f = explainFraming(suite, mode, c, msg);
      expect(f.ok).toBe(false);
      if (!f.ok) expect(f.error).toBe(code);
      const v = verifyHybrid({ suite, mode, context: c, message: msg, publicKey: new Uint8Array(0), signature: new Uint8Array(0) });
      expect(v.error).toBe(code);
    }
  });

  test('255-byte context is accepted and length-prefixed as 0xff', () => {
    const f = explainFraming(ED, 'pure', new Uint8Array(255).fill(0x61), msg);
    if (!f.ok) throw new Error('framing rejected');
    expect(f.mPrimeSegments.find((s) => s.label === 'u8(len(context))')!.bytes).toEqual(Uint8Array.of(0xff));
  });
});
