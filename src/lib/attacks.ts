// Negative attack simulator. Every attack starts from a real signature made with
// the demo key over the current scenario, mutates it the way the pqverify vector
// generator does, and runs the real verifier. Together the attacks reach all 12 codes.

import { buildSignedMessage, bigIntToBytes, bytesToBigIntBE, bytesToBigIntLE, concatBytes, type Mode } from '../pqverify/encoding';
import { ED_L, K1_N, isSuiteId, type SuiteId } from '../pqverify/suites';
import { signClassicalRaw, signComponents, signPqRaw, type HybridKeys } from '../pqverify/sign';
import { ERRORS, verifyHybrid, type ErrorCode, type VerifyInput, type VerifyResult } from '../pqverify/verify';
import { demoKeys, type Bundle } from './bundle';

export interface Scenario {
  suite: SuiteId;
  mode: Mode;
  context: Uint8Array;
  message: Uint8Array;
}

interface AttackEnv {
  s: Scenario;
  victim: HybridKeys;
  attacker: HybridKeys;
  c: Uint8Array;
  q: Uint8Array;
  base: { suite: string; mode: string; context: Uint8Array; message: Uint8Array; publicKey: Uint8Array };
}

export interface Attack {
  id: string;
  title: string;
  detail: string;
  expected: ErrorCode | null;
  build(env: AttackEnv): VerifyInput;
}

function flipBit(bytes: Uint8Array, index: number, bit = 0): Uint8Array {
  const out = Uint8Array.from(bytes);
  out[index] ^= 1 << bit;
  return out;
}

const isEd = (env: AttackEnv) => env.victim.suite.classical.name === 'ed25519';
const ED_IDENTITY = concatBytes(Uint8Array.of(1), new Uint8Array(31));

export const ATTACKS: readonly Attack[] = [
  {
    id: 'baseline',
    title: 'Untouched signature',
    detail: 'Control case: the honest demo signature over the current scenario.',
    expected: null,
    build: ({ base, c, q }) => ({ ...base, signature: concatBytes(c, q) }),
  },
  {
    id: 'payload-tamper',
    title: 'Tamper with the payload',
    detail: 'Flip one bit of the message (or append a byte to an empty one) after signing.',
    expected: ERRORS.BOTH_INVALID,
    build: ({ base, c, q }) => ({
      ...base,
      message: base.message.length ? flipBit(base.message, 0) : Uint8Array.of(0),
      signature: concatBytes(c, q),
    }),
  },
  {
    id: 'context-swap',
    title: 'Verify under another context',
    detail: "Change one context byte. The context sits inside M' and is also the FIPS 204 ctx, so both halves fail.",
    expected: ERRORS.BOTH_INVALID,
    build: ({ base, c, q }) => ({ ...base, context: flipBit(base.context, base.context.length - 1), signature: concatBytes(c, q) }),
  },
  {
    id: 'mode-confusion',
    title: 'Present under the other mode',
    detail: "Same signature, mode switched pure <-> prehash. The mode byte in M' and the FIPS 204 domain byte both change.",
    expected: ERRORS.BOTH_INVALID,
    build: ({ base, s, c, q }) => ({ ...base, mode: s.mode === 'pure' ? 'prehash' : 'pure', signature: concatBytes(c, q) }),
  },
  {
    id: 'pq-wrong-variant',
    title: 'PQ half uses the wrong FIPS 204 variant',
    detail: "Classical half is correct; the PQ half signs the same M' with pure ML-DSA instead of HashML-DSA (or the reverse).",
    expected: ERRORS.PQ_INVALID,
    build: ({ base, s, victim, c }) => {
      const signed = buildSignedMessage(s.suite, s.mode, s.context, s.message);
      const other: Mode = s.mode === 'pure' ? 'prehash' : 'pure';
      return { ...base, signature: concatBytes(c, signPqRaw(victim, other, signed, s.context)) };
    },
  },
  {
    id: 'classical-forged',
    title: 'Classical half forged',
    detail: 'Classical half made with an unrelated key; PQ half honest.',
    expected: ERRORS.CLASSICAL_INVALID,
    build: ({ base, s, attacker, q }) => ({
      ...base,
      signature: concatBytes(signComponents(attacker, s.mode, s.context, s.message).classical, q),
    }),
  },
  {
    id: 'pq-forged',
    title: 'PQ half forged',
    detail: 'PQ half made with an unrelated ML-DSA key; classical half honest.',
    expected: ERRORS.PQ_INVALID,
    build: ({ base, s, attacker, c }) => ({
      ...base,
      signature: concatBytes(c, signComponents(attacker, s.mode, s.context, s.message).pq),
    }),
  },
  {
    id: 'pq-bitflip',
    title: 'Flip one bit in the ML-DSA signature',
    detail: 'Bit 0 of pq_sig[100] flipped.',
    expected: ERRORS.PQ_INVALID,
    build: ({ base, c, q }) => ({ ...base, signature: concatBytes(c, flipBit(q, 100)) }),
  },
  {
    id: 'pq-hint-garbage',
    title: 'Malformed ML-DSA hint encoding',
    detail: 'Last 16 bytes of pq_sig (the hint vector) overwritten with 0xff.',
    expected: ERRORS.PQ_INVALID,
    build: ({ base, c, q }) => ({ ...base, signature: concatBytes(c, q.subarray(0, q.length - 16), new Uint8Array(16).fill(0xff)) }),
  },
  {
    id: 'pq-domain-stripped',
    title: 'Strip the framing from the PQ half',
    detail: "PQ half is a standalone ML-DSA signature over the raw payload, not over M'.",
    expected: ERRORS.PQ_INVALID,
    build: ({ base, s, victim, c }) => ({ ...base, signature: concatBytes(c, signPqRaw(victim, s.mode, s.message, s.context)) }),
  },
  {
    id: 'classical-domain-stripped',
    title: 'Strip the framing from the classical half',
    detail: "Classical half signs the raw payload instead of M'.",
    expected: ERRORS.CLASSICAL_INVALID,
    build: ({ base, s, victim, q }) => ({ ...base, signature: concatBytes(signClassicalRaw(victim, s.message), q) }),
  },
  {
    id: 'classical-malleated',
    title: 'Malleate the classical signature',
    detail: 'Ed25519: S replaced by S + L. secp256k1: s replaced by n - s (high-S). The equation still holds; strict encoding rules refuse it.',
    expected: ERRORS.CLASSICAL_SIG_ENCODING,
    build: (env) => {
      const { base, c, q } = env;
      const head = c.subarray(0, 32);
      const tail = isEd(env)
        ? bigIntToBytes(bytesToBigIntLE(c.subarray(32)) + ED_L, 32, true)
        : bigIntToBytes(K1_N - bytesToBigIntBE(c.subarray(32)), 32, false);
      return { ...base, signature: concatBytes(head, tail, q) };
    },
  },
  {
    id: 'classical-small-order-r',
    title: 'Small-order or out-of-range R / r',
    detail: 'Ed25519: R is the identity point. secp256k1: r = n. Rejected before any equation is evaluated.',
    expected: ERRORS.CLASSICAL_SIG_ENCODING,
    build: (env) => {
      const { base, c, q } = env;
      const r = isEd(env) ? ED_IDENTITY : bigIntToBytes(K1_N, 32, false);
      return { ...base, signature: concatBytes(r, c.subarray(32), q) };
    },
  },
  {
    id: 'classical-weak-key',
    title: 'Weak or malformed classical key',
    detail: 'Ed25519: identity point as the key. secp256k1: SEC1 prefix 0x05.',
    expected: ERRORS.CLASSICAL_PUBKEY,
    build: (env) => {
      const { base, victim, c, q } = env;
      let cpk: Uint8Array;
      if (isEd(env)) cpk = ED_IDENTITY;
      else {
        cpk = Uint8Array.from(victim.classicalPublic);
        cpk[0] = 0x05;
      }
      return { ...base, publicKey: concatBytes(cpk, victim.pqPublic), signature: concatBytes(c, q) };
    },
  },
  {
    id: 'sig-truncated',
    title: 'Truncate the signature',
    detail: 'Hybrid signature one byte short.',
    expected: ERRORS.SIG_LENGTH,
    build: ({ base, c, q }) => ({ ...base, signature: concatBytes(c, q).subarray(0, -1) }),
  },
  {
    id: 'pubkey-extended',
    title: 'Append a byte to the public key',
    detail: 'Hybrid public key with one trailing byte. There are no length prefixes to absorb it.',
    expected: ERRORS.PUBKEY_LENGTH,
    build: ({ base, c, q }) => ({ ...base, publicKey: concatBytes(base.publicKey, Uint8Array.of(0)), signature: concatBytes(c, q) }),
  },
  {
    id: 'cross-suite',
    title: 'Present under the other suite id',
    detail: 'Same key and signature, other suite id. The fixed lengths differ, so it never reaches a signature check.',
    expected: ERRORS.PUBKEY_LENGTH,
    build: ({ base, s, c, q }) => ({
      ...base,
      suite: s.suite === 'pqverify-v1/ed25519+ml-dsa-65' ? 'pqverify-v1/secp256k1+ml-dsa-87' : 'pqverify-v1/ed25519+ml-dsa-65',
      signature: concatBytes(c, q),
    }),
  },
  {
    id: 'context-empty',
    title: 'Empty context',
    detail: 'A zero-length context is refused so callers cannot forget to set one.',
    expected: ERRORS.CONTEXT,
    build: ({ base, c, q }) => ({ ...base, context: new Uint8Array(0), signature: concatBytes(c, q) }),
  },
  {
    id: 'mode-unknown',
    title: 'Unknown mode',
    detail: 'Mode "hashed" is neither "pure" nor "prehash".',
    expected: ERRORS.MODE,
    build: ({ base, c, q }) => ({ ...base, mode: 'hashed', signature: concatBytes(c, q) }),
  },
  {
    id: 'suite-unknown',
    title: 'Unknown suite id',
    detail: 'pqverify-v1/ed25519+ml-dsa-44 is not defined by the spec.',
    expected: ERRORS.SUITE,
    build: ({ base, c, q }) => ({ ...base, suite: 'pqverify-v1/ed25519+ml-dsa-44', signature: concatBytes(c, q) }),
  },
  {
    id: 'input-type',
    title: 'Message passed as a string',
    detail: 'Strings are never accepted in place of bytes.',
    expected: ERRORS.INPUT_TYPE,
    build: ({ base, c, q }) => ({ ...base, message: 'hello', signature: concatBytes(c, q) }),
  },
  {
    id: 'internal',
    title: 'Input object whose getter throws',
    detail: 'verifyHybrid never throws. Any exception, from the caller or a backend, becomes E_INTERNAL.',
    expected: ERRORS.INTERNAL,
    build: ({ base, c, q }) => {
      const input = { ...base, signature: concatBytes(c, q) } as VerifyInput;
      Object.defineProperty(input, 'publicKey', {
        enumerable: true,
        get() {
          throw new Error('simulated caller bug');
        },
      });
      return input;
    },
  },
];

export function makeEnv(s: Scenario): AttackEnv {
  const victim = demoKeys(s.suite, 'victim');
  const attacker = demoKeys(s.suite, 'attacker');
  const { classical: c, pq: q } = signComponents(victim, s.mode, s.context, s.message);
  return {
    s,
    victim,
    attacker,
    c,
    q,
    base: { suite: s.suite, mode: s.mode, context: s.context, message: s.message, publicKey: victim.publicKey },
  };
}

export interface AttackOutcome {
  id: string;
  expected: ErrorCode | null;
  result: VerifyResult;
  pass: boolean;
  /** Present when every field is plain bytes, so the result can be opened in the workbench. */
  bundle: Bundle | null;
}

function toBundle(a: Attack, input: VerifyInput): Bundle | null {
  const desc = Object.getOwnPropertyDescriptors(input);
  const fields = ['context', 'message', 'publicKey', 'signature'] as const;
  if (fields.some((f) => !desc[f] || !('value' in desc[f]) || !(desc[f].value instanceof Uint8Array))) return null;
  if (typeof input.suite !== 'string' || typeof input.mode !== 'string') return null;
  return {
    label: `Attack: ${a.title}`,
    source: 'attack',
    suite: input.suite,
    mode: input.mode,
    context: input.context as Uint8Array,
    message: input.message as Uint8Array,
    publicKey: input.publicKey as Uint8Array,
    signature: input.signature as Uint8Array,
  };
}

export function runAttack(a: Attack, env: AttackEnv): AttackOutcome {
  const input = a.build(env);
  const result = verifyHybrid(input);
  return { id: a.id, expected: a.expected, result, pass: result.error === a.expected, bundle: toBundle(a, input) };
}

export function scenarioIsSignable(suite: string, mode: string, context: Uint8Array): suite is SuiteId {
  return isSuiteId(suite) && (mode === 'pure' || mode === 'prehash') && context.length >= 1 && context.length <= 255;
}
