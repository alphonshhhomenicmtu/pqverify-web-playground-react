import { describe, expect, test } from 'vitest';
import {
  bigIntToBytes,
  buildSignedMessage,
  bytesToBigIntBE,
  bytesToBigIntLE,
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8Bytes,
  type Mode,
} from '../src/pqverify/encoding';
import { keygen, signHybrid } from '../src/pqverify/sign';
import { getSuite, SUITE_IDS } from '../src/pqverify/suites';
import { ERRORS, verifyHybrid, type ErrorCode } from '../src/pqverify/verify';
import { traceStages } from '../src/lib/errors';
import { explainFraming } from '../src/lib/framing';
import { decodeVector, summarize, type VectorRecord } from '../src/lib/vectors';
import { describeOffset } from '../src/components/WireInspector';

const ED = 'pqverify-v1/ed25519+ml-dsa-65';
const K1 = 'pqverify-v1/secp256k1+ml-dsa-87';
const seed = new Uint8Array(32).fill(0x5a);
const ctx = utf8Bytes('playground/fuzz/v1');
const msg = utf8Bytes('browser-payload');
const kEd = keygen(ED, seed);
const kK1 = keygen(K1, seed);
const sigEd = signHybrid(kEd, 'pure', ctx, msg);
const sigK1 = signHybrid(kK1, 'prehash', ctx, msg);

function xorshift32(init: number) {
  let x = init >>> 0;
  return () => {
    x ^= (x << 13) >>> 0;
    x ^= x >>> 17;
    x ^= (x << 5) >>> 0;
    return x >>> 0;
  };
}

describe('TS verifier & encoding adversarial hardening', () => {
  test('suite checkSignature/checkPublicKey enforce exact lengths and pq rejects unknown modes', () => {
    const ed = getSuite(ED)!;
    const k1 = getSuite(K1)!;

    expect(ed.classical.checkSignature(sigEd.subarray(0, 32))).toBe(false);
    expect(ed.classical.checkSignature(concatBytes(sigEd.subarray(0, 64), Uint8Array.of(0)))).toBe(false);
    expect(k1.classical.checkSignature(concatBytes(sigK1.subarray(0, 32), Uint8Array.of(1)))).toBe(false);
    expect(k1.classical.checkSignature(concatBytes(sigK1.subarray(0, 64), Uint8Array.of(0)))).toBe(false);
    expect(ed.classical.checkPublicKey(concatBytes(kEd.classicalPublic, Uint8Array.of(0)))).toBe(false);
    expect(k1.classical.checkPublicKey(kK1.classicalPublic.subarray(0, 32))).toBe(false);

    const mPrime = buildSignedMessage(ED, 'pure', ctx, msg);
    expect(() => ed.pq.verify('bogus' as Mode, sigEd.subarray(64), mPrime, kEd.pqPublic, ctx)).toThrow(TypeError);
    expect(() => ed.pq.sign('__proto__' as Mode, mPrime, kEd.pqSecret, ctx)).toThrow(TypeError);
  });

  test('encoding helpers reject non-Uint8Array, bad hex, and bigint overflow/negatives', () => {
    expect(() => bytesToHex('hello' as unknown as Uint8Array)).toThrow(TypeError);
    expect(() => bytesToBigIntBE('hello' as unknown as Uint8Array)).toThrow(TypeError);
    expect(() => bytesToBigIntLE([] as unknown as Uint8Array)).toThrow(TypeError);
    expect(() => concatBytes([1, 2] as unknown as Uint8Array)).toThrow(TypeError);
    expect(() => utf8Bytes(null as unknown as string)).toThrow(TypeError);
    expect(() => hexToBytes('0x00')).toThrow(TypeError);
    expect(() => hexToBytes('FF')).toThrow(TypeError);
    expect(() => hexToBytes('00\0')).toThrow(TypeError);
    expect(() => bigIntToBytes(-1n, 32, true)).toThrow(RangeError);
    expect(() => bigIntToBytes(256n, 1, false)).toThrow(RangeError);
    expect(() => bigIntToBytes(1n, -1, false)).toThrow(RangeError);
  });

  test('verifyHybrid rejects detached ArrayBuffers, Proxies, and Object.prototype pollution', () => {
    const emptySig = signHybrid(kEd, 'pure', ctx, new Uint8Array(0));
    const ab = new ArrayBuffer(8);
    const detached = new Uint8Array(ab);
    structuredClone(ab, { transfer: [ab] });

    expect(verifyHybrid({
      suite: ED, mode: 'pure', context: ctx, message: detached, publicKey: kEd.publicKey, signature: emptySig,
    }).error).toBe(ERRORS.INPUT_TYPE);

    const proxied = new Proxy(sigEd, {});
    expect(verifyHybrid({
      suite: ED, mode: 'pure', context: ctx, message: msg, publicKey: kEd.publicKey, signature: proxied,
    }).error).toBe(ERRORS.INPUT_TYPE);

    const proto = Object.prototype as Record<string, unknown>;
    proto.mode = 'pure';
    try {
      const r = verifyHybrid({
        suite: ED,
        mode: undefined,
        context: ctx,
        message: msg,
        publicKey: kEd.publicKey,
        signature: sigEd,
      });
      expect(r.valid).toBe(false);
      expect(r.error).toBe(ERRORS.MODE);
    } finally {
      delete proto.mode;
    }
  });

  test('deterministic 80-case mutation fuzz never throws or forges valid=true', () => {
    const rand = xorshift32(0xdeadbeef);
    const validCodes = new Set(Object.values(ERRORS));
    for (let i = 0; i < 80; i++) {
      const isEd = (i & 1) === 0;
      const suite = isEd ? ED : K1;
      const mode: Mode = isEd ? 'pure' : 'prehash';
      const pk = Uint8Array.from(isEd ? kEd.publicKey : kK1.publicKey);
      const sig = Uint8Array.from(isEd ? sigEd : sigK1);
      if (i % 3 === 0) sig[rand() % sig.length] ^= 1 << (rand() & 7);
      else if (i % 3 === 1) pk[rand() % pk.length] ^= 1 << (rand() & 7);
      else sig.set(new Uint8Array(16).fill(0xff), sig.length - 16);

      const r = verifyHybrid({ suite, mode, context: ctx, message: msg, publicKey: pk, signature: sig });
      expect(Object.isFrozen(r)).toBe(true);
      expect(r.valid).toBe(false);
      expect(validCodes.has(r.error as ErrorCode)).toBe(true);
    }
  });
});

describe('playground helper prototype & bounds hardening', () => {
  test('summarize handles prototype property suite/error names without corruption', () => {
    const hostile: VectorRecord[] = [
      {
        id: 'cross-suite/proto',
        suite: 'toString',
        mode: 'pure',
        context_hex: 'aa',
        message_hex: '',
        public_key_hex: '',
        signature_hex: '',
        expected: { valid: false, error: 'constructor' as unknown as ErrorCode },
        comment: 'proto test',
      },
      {
        id: 'cross-suite/proto2',
        suite: '__proto__',
        mode: 'pure',
        context_hex: 'aa',
        message_hex: '',
        public_key_hex: '',
        signature_hex: '',
        expected: { valid: false, error: 'toString' as unknown as ErrorCode },
        comment: 'proto test 2',
      },
    ];
    const s = summarize(hostile);
    expect(s.bySuite['toString']).toBe(1);
    expect(s.bySuite['__proto__']).toBe(1);
    expect(s.byError['constructor']).toBe(1);
    expect(s.byError['toString']).toBe(1);
  });

  test('traceStages, explainFraming, decodeVector, and describeOffset fail closed on malformed inputs', () => {
    const unknownTrace = traceStages('toString' as unknown as ErrorCode);
    expect(unknownTrace.inputs).toBe('fail');
    expect(unknownTrace.components).toBe('not-reached');

    const badFraming = explainFraming(ED, 'pure', 'not-bytes' as unknown as Uint8Array, msg);
    expect(badFraming.ok).toBe(false);
    if (!badFraming.ok) expect(badFraming.error).toBe(ERRORS.INPUT_TYPE);

    expect(() => decodeVector(null as unknown as VectorRecord)).toThrow(/must be an object/);
    expect(() => decodeVector([] as unknown as VectorRecord)).toThrow(/must be an object/);

    const edSuite = getSuite(SUITE_IDS[0]);
    expect(describeOffset(edSuite, 'signature', -1).region).toBe('extra');
    expect(describeOffset(edSuite, 'publicKey', Number.NaN).region).toBe('extra');
  });
});
