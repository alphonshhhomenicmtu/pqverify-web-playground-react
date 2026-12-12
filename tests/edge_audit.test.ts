import { describe, expect, test } from 'vitest';
import { buildSignedMessage, concatBytes, hexToBytes, utf8Bytes, type Mode } from '../src/pqverify/encoding';
import { keygen, signComponents } from '../src/pqverify/sign';
import { ERRORS, verifyHybrid } from '../src/pqverify/verify';

const ED = 'pqverify-v1/ed25519+ml-dsa-65';
const ctx = utf8Bytes('playground/audit/v1');
const msg = utf8Bytes('payload');
const keys = keygen(ED, new Uint8Array(32).fill(0x77));
const comps = signComponents(keys, 'pure', ctx, msg);

describe('WAVE18HR TS verifier & framing fail-closed edge guards', () => {
  test('buildSignedMessage blocks silent u8 context truncation and bogus modes', () => {
    expect(() => buildSignedMessage(ED, 'pure', new Uint8Array(0), msg)).toThrow(RangeError);
    expect(() => buildSignedMessage(ED, 'pure', new Uint8Array(256), msg)).toThrow(RangeError);
    expect(() => buildSignedMessage(ED, 'bogus' as Mode, ctx, msg)).toThrow(TypeError);
    expect(() => buildSignedMessage(ED, 'toString' as Mode, ctx, msg)).toThrow(TypeError);
    expect(() => buildSignedMessage('', 'pure', ctx, msg)).toThrow(RangeError);
  });

  test('Ed25519 rejects torsion keys and R even when valid PQ half is paired', () => {
    const order8 = hexToBytes('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05');
    const pkRes = verifyHybrid({
      suite: ED,
      mode: 'pure',
      context: ctx,
      message: msg,
      publicKey: concatBytes(order8, keys.pqPublic),
      signature: concatBytes(comps.classical, comps.pq),
    });
    expect(pkRes).toEqual({ valid: false, error: ERRORS.CLASSICAL_PUBKEY, classical: false, pq: false });

    const rRes = verifyHybrid({
      suite: ED,
      mode: 'pure',
      context: ctx,
      message: msg,
      publicKey: keys.publicKey,
      signature: concatBytes(order8, comps.classical.subarray(32), comps.pq),
    });
    expect(rRes).toEqual({ valid: false, error: ERRORS.CLASSICAL_SIG_ENCODING, classical: false, pq: false });
  });
});
