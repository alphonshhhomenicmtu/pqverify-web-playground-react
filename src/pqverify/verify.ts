// Hybrid verification. TypeScript port of pqverify v0.1.0 `src/verify.js`.
// A signature is valid iff the classical component AND the post-quantum
// component both verify over the same domain-separated message.

import { buildSignedMessage, CONTEXT_MAX, CONTEXT_MIN, type Mode } from './encoding';
import { getSuite, MODES } from './suites';

export const ERRORS = Object.freeze({
  SUITE: 'E_SUITE',
  MODE: 'E_MODE',
  CONTEXT: 'E_CONTEXT',
  INPUT_TYPE: 'E_INPUT_TYPE',
  PUBKEY_LENGTH: 'E_PUBKEY_LENGTH',
  SIG_LENGTH: 'E_SIG_LENGTH',
  CLASSICAL_PUBKEY: 'E_CLASSICAL_PUBKEY',
  CLASSICAL_SIG_ENCODING: 'E_CLASSICAL_SIG_ENCODING',
  CLASSICAL_INVALID: 'E_CLASSICAL_INVALID',
  PQ_INVALID: 'E_PQ_INVALID',
  BOTH_INVALID: 'E_BOTH_INVALID',
  INTERNAL: 'E_INTERNAL',
} as const);

export type ErrorCode = (typeof ERRORS)[keyof typeof ERRORS];

/** The 12 codes, in the order the verifier checks for them. */
export const ERROR_CODES: readonly ErrorCode[] = Object.freeze(Object.values(ERRORS));

export interface VerifyInput {
  suite: unknown;
  mode: unknown;
  context: unknown;
  message: unknown;
  publicKey: unknown;
  signature: unknown;
}

export interface VerifyResult {
  valid: boolean;
  error: ErrorCode | null;
  classical: boolean;
  pq: boolean;
}

function reject(error: ErrorCode, classical = false, pq = false): VerifyResult {
  return Object.freeze({ valid: false, error, classical, pq });
}

function isBytes(x: unknown): x is Uint8Array {
  return x instanceof Uint8Array;
}

// Returns true or false for a normal result, and null if the check threw.
function safely(fn: () => boolean): boolean | null {
  try {
    return fn() === true;
  } catch {
    return null;
  }
}

/** Verify a hybrid signature. Never throws: any exception becomes E_INTERNAL. */
export function verifyHybrid(input: VerifyInput | null | undefined): VerifyResult {
  try {
    return verifyUnguarded(input);
  } catch {
    return reject(ERRORS.INTERNAL);
  }
}

function verifyUnguarded(input: VerifyInput | null | undefined): VerifyResult {
  const { suite: suiteId, mode, context, message, publicKey, signature } = input ?? ({} as Partial<VerifyInput>);

  const suite = typeof suiteId === 'string' ? getSuite(suiteId) : null;
  if (!suite) return reject(ERRORS.SUITE);
  if (!MODES.includes(mode as Mode)) return reject(ERRORS.MODE);
  if (context === undefined || context === null) return reject(ERRORS.CONTEXT);
  if (!isBytes(context)) return reject(ERRORS.INPUT_TYPE);
  if (context.length < CONTEXT_MIN || context.length > CONTEXT_MAX) return reject(ERRORS.CONTEXT);
  if (!isBytes(message) || !isBytes(publicKey) || !isBytes(signature)) return reject(ERRORS.INPUT_TYPE);
  if (publicKey.length !== suite.publicKeyLength) return reject(ERRORS.PUBKEY_LENGTH);
  if (signature.length !== suite.signatureLength) return reject(ERRORS.SIG_LENGTH);

  const { classical, pq } = suite;
  const cPk = publicKey.subarray(0, classical.publicKeyLength);
  const qPk = publicKey.subarray(classical.publicKeyLength);
  const cSig = signature.subarray(0, classical.signatureLength);
  const qSig = signature.subarray(classical.signatureLength);

  if (safely(() => classical.checkPublicKey(cPk)) !== true) return reject(ERRORS.CLASSICAL_PUBKEY);
  if (safely(() => classical.checkSignature(cSig)) !== true) return reject(ERRORS.CLASSICAL_SIG_ENCODING);

  const m = mode as Mode;
  const signed = buildSignedMessage(suite.id, m, context, message);

  // Both components are always evaluated; neither result short-circuits the other.
  const cOk = safely(() => classical.verify(cSig, signed, cPk));
  const qOk = safely(() => pq.verify(m, qSig, signed, qPk, context));

  if (cOk === null || qOk === null) return reject(ERRORS.INTERNAL, cOk === true, qOk === true);
  if (cOk && qOk) return Object.freeze({ valid: true, error: null, classical: true, pq: true });
  if (!cOk && !qOk) return reject(ERRORS.BOTH_INVALID);
  return cOk ? reject(ERRORS.PQ_INVALID, true, false) : reject(ERRORS.CLASSICAL_INVALID, false, true);
}
