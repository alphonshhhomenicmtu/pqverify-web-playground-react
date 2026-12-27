import { describe, expect, test } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import {
  bigIntToBytes,
  buildSignedMessage,
  bytesToBigIntLE,
  concatBytes,
  hexToBytes,
  utf8Bytes,
  type Mode,
} from '../src/pqverify/encoding';
import { keygen, signComponents } from '../src/pqverify/sign';
import { ED_L, getSuite } from '../src/pqverify/suites';
import { ERRORS, verifyHybrid } from '../src/pqverify/verify';

const ED = 'pqverify-v1/ed25519+ml-dsa-65';
const ctx = utf8Bytes('playground/audit/v1');
const msg = utf8Bytes('payload');
const keys = keygen(ED, new Uint8Array(32).fill(0x77));
const comps = signComponents(keys, 'pure', ctx, msg);

describe('TS verifier & framing fail-closed edge guards', () => {
  test('buildSignedMessage blocks silent u8 context truncation and bogus modes', () => {
    expect(() => buildSignedMessage(ED, 'pure', new Uint8Array(0), msg)).toThrow(RangeError);
    expect(() => buildSignedMessage(ED, 'pure', new Uint8Array(256), msg)).toThrow(RangeError);
    expect(() => buildSignedMessage(ED, 'bogus' as Mode, ctx, msg)).toThrow(TypeError);
    expect(() => buildSignedMessage(ED, 'toString' as Mode, ctx, msg)).toThrow(TypeError);
    expect(() => buildSignedMessage('', 'pure', ctx, msg)).toThrow(RangeError);
  });

  test('Ed25519 rejects all 8 canonical small-order torsion points in pk and R even when valid PQ half is paired', () => {
    const eightTorsionHex = [
      '0100000000000000000000000000000000000000000000000000000000000000',
      'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
      '0000000000000000000000000000000000000000000000000000000000000000',
      '0000000000000000000000000000000000000000000000000000000000000080',
      '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
      '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
      'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
      'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
    ];
    for (const h of eightTorsionHex) {
      const pt = hexToBytes(h);
      expect(ed25519.Point.fromBytes(pt, false).isSmallOrder()).toBe(true);

      const pkRes = verifyHybrid({
        suite: ED,
        mode: 'pure',
        context: ctx,
        message: msg,
        publicKey: concatBytes(pt, keys.pqPublic),
        signature: concatBytes(comps.classical, comps.pq),
      });
      expect(pkRes).toEqual({ valid: false, error: ERRORS.CLASSICAL_PUBKEY, classical: false, pq: false });

      const rRes = verifyHybrid({
        suite: ED,
        mode: 'pure',
        context: ctx,
        message: msg,
        publicKey: keys.publicKey,
        signature: concatBytes(pt, comps.classical.subarray(32), comps.pq),
      });
      expect(rRes).toEqual({ valid: false, error: ERRORS.CLASSICAL_SIG_ENCODING, classical: false, pq: false });
    }
  });

  test('Ed25519 enforces strict cofactorless equation ([S]B == R + [k]A): rejects all 7/7 torsion-perturbed R + T and A + T2', () => {
    const hashed = sha512(keys.classicalSecret);
    const clamped = hashed.slice(0, 32);
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    const a = bytesToBigIntLE(clamped) % ED_L;
    const A = ed25519.Point.fromBytes(keys.classicalPublic, false);
    expect(ed25519.Point.BASE.multiply(a).equals(A)).toBe(true);

    const mPrime = buildSignedMessage(ED, 'pure', ctx, msg);
    const edSuite = getSuite(ED)!;
    const sevenNonIdentityTorsionHex = [
      'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
      '0000000000000000000000000000000000000000000000000000000000000000',
      '0000000000000000000000000000000000000000000000000000000000000080',
      '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
      '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
      'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
      'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
    ];

    const rScalar = 0x123456789abcdef123456789n;
    const Rbase = ed25519.Point.BASE.multiply(rScalar);

    for (const h of sevenNonIdentityTorsionHex) {
      const T = ed25519.Point.fromBytes(hexToBytes(h), false);
      const Rprime = Rbase.add(T);
      expect(Rprime.isSmallOrder()).toBe(false);
      const rPrimeBytes = Rprime.toBytes();
      const kPrime = bytesToBigIntLE(sha512(concatBytes(rPrimeBytes, keys.classicalPublic, mPrime))) % ED_L;
      const sPrime = (rScalar + kPrime * a) % ED_L;
      const cSig = concatBytes(rPrimeBytes, bigIntToBytes(sPrime, 32, true));

      expect(ed25519.verify(cSig, mPrime, keys.classicalPublic, { zip215: false })).toBe(true);
      expect(edSuite.classical.verify(cSig, mPrime, keys.classicalPublic)).toBe(false);

      const res = verifyHybrid({
        suite: ED,
        mode: 'pure',
        context: ctx,
        message: msg,
        publicKey: keys.publicKey,
        signature: concatBytes(cSig, comps.pq),
      });
      expect(res).toEqual({ valid: false, error: ERRORS.CLASSICAL_INVALID, classical: false, pq: true });
    }

    const T2 = ed25519.Point.fromBytes(hexToBytes(sevenNonIdentityTorsionHex[0]), false);
    const Aprime = A.add(T2);
    expect(Aprime.isSmallOrder()).toBe(false);
    const aPrimeBytes = Aprime.toBytes();
    let rOdd = 1n;
    let rOddBytes: Uint8Array;
    let kOdd: bigint;
    while (true) {
      rOddBytes = ed25519.Point.BASE.multiply(rOdd).toBytes();
      kOdd = bytesToBigIntLE(sha512(concatBytes(rOddBytes, aPrimeBytes, mPrime))) % ED_L;
      if ((kOdd & 1n) === 1n) break;
      rOdd += 1n;
    }
    const sOdd = (rOdd + kOdd * a) % ED_L;
    const cSigMixedPk = concatBytes(rOddBytes, bigIntToBytes(sOdd, 32, true));
    expect(ed25519.verify(cSigMixedPk, mPrime, aPrimeBytes, { zip215: false })).toBe(true);
    expect(edSuite.classical.verify(cSigMixedPk, mPrime, aPrimeBytes)).toBe(false);

    const resMixedPk = verifyHybrid({
      suite: ED,
      mode: 'pure',
      context: ctx,
      message: msg,
      publicKey: concatBytes(aPrimeBytes, keys.pqPublic),
      signature: concatBytes(cSigMixedPk, comps.pq),
    });
    expect(resMixedPk).toEqual({ valid: false, error: ERRORS.CLASSICAL_INVALID, classical: false, pq: true });
  });
});
