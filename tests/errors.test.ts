import { describe, expect, test } from 'vitest';
import { ATTACKS, makeEnv, runAttack, type Scenario } from '../src/lib/attacks';
import { demoKeys, signDemoBundle, DEFAULT_CONTEXT, DEFAULT_MESSAGE } from '../src/lib/bundle';
import { ERROR_INFO, STAGES, traceStages } from '../src/lib/errors';
import { VECTORS } from '../src/lib/vectors';
import { bytesToHex, utf8Bytes } from '../src/pqverify/encoding';
import { SUITE_IDS } from '../src/pqverify/suites';
import { ERROR_CODES, ERRORS, verifyHybrid } from '../src/pqverify/verify';

describe('error codes', () => {
  test('exactly the 12 codes from the spec, in verification order', () => {
    expect(ERROR_CODES).toEqual([
      'E_SUITE',
      'E_MODE',
      'E_CONTEXT',
      'E_INPUT_TYPE',
      'E_PUBKEY_LENGTH',
      'E_SIG_LENGTH',
      'E_CLASSICAL_PUBKEY',
      'E_CLASSICAL_SIG_ENCODING',
      'E_CLASSICAL_INVALID',
      'E_PQ_INVALID',
      'E_BOTH_INVALID',
      'E_INTERNAL',
    ]);
    expect(Object.keys(ERROR_INFO).sort()).toEqual([...ERROR_CODES].sort());
  });

  test('stage order never goes backwards along the code list', () => {
    const order = STAGES.map((s) => s.id);
    let last = 0;
    for (const code of ERROR_CODES) {
      const idx = order.indexOf(ERROR_INFO[code].stage);
      expect(idx).toBeGreaterThanOrEqual(last);
      last = idx;
    }
  });

  test('trace marks the failing stage and nothing after it', () => {
    expect(traceStages(null)).toEqual({ inputs: 'pass', lengths: 'pass', encoding: 'pass', components: 'pass' });
    expect(traceStages(ERRORS.SIG_LENGTH)).toEqual({ inputs: 'pass', lengths: 'fail', encoding: 'not-reached', components: 'not-reached' });
    expect(traceStages(ERRORS.CLASSICAL_SIG_ENCODING)).toEqual({ inputs: 'pass', lengths: 'pass', encoding: 'fail', components: 'not-reached' });
  });

  test('verifyHybrid never throws, even on hostile input', () => {
    const hostile: unknown[] = [null, undefined, 42, 'x', [], {}, new Proxy({}, { get: () => { throw new Error('boom'); } })];
    for (const h of hostile) {
      expect(() => verifyHybrid(h as never)).not.toThrow();
      expect(verifyHybrid(h as never).valid).toBe(false);
    }
  });

  test('missing context is E_CONTEXT, wrong-typed context is E_INPUT_TYPE', () => {
    const base = { suite: SUITE_IDS[0], mode: 'pure', message: new Uint8Array(), publicKey: new Uint8Array(), signature: new Uint8Array() };
    expect(verifyHybrid({ ...base, context: undefined }).error).toBe(ERRORS.CONTEXT);
    expect(verifyHybrid({ ...base, context: null }).error).toBe(ERRORS.CONTEXT);
    expect(verifyHybrid({ ...base, context: 'ctx' }).error).toBe(ERRORS.INPUT_TYPE);
  });
});

describe('demo signer', () => {
  test('reproduces the published valid-pure vectors byte for byte (same seeds, deterministic signing)', () => {
    for (const suite of SUITE_IDS) {
      const tag = suite.split('/')[1];
      const v = VECTORS.find((x) => x.id === `${tag}/valid-pure`)!;
      const b = signDemoBundle(suite, 'pure', utf8Bytes(DEFAULT_CONTEXT), utf8Bytes(DEFAULT_MESSAGE));
      expect(bytesToHex(b.publicKey)).toBe(v.public_key_hex);
      expect(bytesToHex(b.signature)).toBe(v.signature_hex);
    }
  });

  test('demo keys are cached and distinct per role', () => {
    expect(demoKeys(SUITE_IDS[0])).toBe(demoKeys(SUITE_IDS[0]));
    expect(bytesToHex(demoKeys(SUITE_IDS[0], 'attacker').publicKey)).not.toBe(bytesToHex(demoKeys(SUITE_IDS[0]).publicKey));
  });
});

describe('negative attack simulator', () => {
  const scenarios: Scenario[] = SUITE_IDS.flatMap((suite) =>
    (['pure', 'prehash'] as const).map((mode) => ({
      suite,
      mode,
      context: utf8Bytes('org.example.playground/v1'),
      message: utf8Bytes('attack me'),
    })),
  );
  scenarios.push({ suite: SUITE_IDS[1], mode: 'pure', context: Uint8Array.of(0), message: new Uint8Array(0) });

  test.each(scenarios.map((s) => [`${s.suite} ${s.mode} ctx=${s.context.length}B msg=${s.message.length}B`, s] as const))(
    'every attack yields its documented code: %s',
    (_name, s) => {
      const env = makeEnv(s);
      for (const a of ATTACKS) {
        const out = runAttack(a, env);
        expect({ id: a.id, error: out.result.error }).toEqual({ id: a.id, error: a.expected });
        expect(out.result.valid).toBe(a.expected === null);
      }
    },
  );

  test('the attacks reach all 12 error codes', () => {
    const reached = new Set(ATTACKS.map((a) => a.expected).filter(Boolean));
    expect([...reached].sort()).toEqual([...ERROR_CODES].sort());
  });

  test('byte-only attacks can be opened in the workbench; type and getter attacks cannot', () => {
    const env = makeEnv(scenarios[0]);
    for (const a of ATTACKS) {
      const out = runAttack(a, env);
      if (a.id === 'input-type' || a.id === 'internal') expect(out.bundle).toBeNull();
      else {
        expect(out.bundle).not.toBeNull();
        expect(verifyHybrid(out.bundle!).error).toBe(a.expected);
      }
    }
  });
});
