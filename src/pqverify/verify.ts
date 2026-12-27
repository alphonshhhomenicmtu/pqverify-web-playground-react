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

const TypedArrayProto = Object.getPrototypeOf(Uint8Array.prototype) as Uint8Array;
const getByteLength = Object.getOwnPropertyDescriptor(TypedArrayProto, 'byteLength')!.get as (this: Uint8Array) => number;
const getByteOffset = Object.getOwnPropertyDescriptor(TypedArrayProto, 'byteOffset')!.get as (this: Uint8Array) => number;
const getBuffer = Object.getOwnPropertyDescriptor(TypedArrayProto, 'buffer')!.get as (this: Uint8Array) => ArrayBufferLike;
const getDetached = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'detached')?.get as
  | ((this: ArrayBuffer) => boolean)
  | undefined;
const hasSharedArrayBuffer = typeof SharedArrayBuffer === 'function';

interface BytesMeta {
  buffer: ArrayBufferLike;
  byteOffset: number;
  byteLength: number;
  isShared: boolean;
}

function readField(obj: object, key: string): unknown {
  const value = (obj as Record<string, unknown>)[key];
  if (!Object.prototype.hasOwnProperty.call(obj, key) && Object.prototype.hasOwnProperty.call(Object.prototype, key)) {
    return undefined;
  }
  return value;
}

function inspectBytes(x: unknown): BytesMeta | null {
  if (!(x instanceof Uint8Array)) return null;
  let buffer: ArrayBufferLike;
  let byteOffset: number;
  let byteLength: number;
  try {
    buffer = getBuffer.call(x);
    byteOffset = getByteOffset.call(x);
    byteLength = getByteLength.call(x);
  } catch {
    return null;
  }
  if (getDetached && buffer instanceof ArrayBuffer && getDetached.call(buffer)) return null;
  return {
    buffer,
    byteOffset,
    byteLength,
    isShared: hasSharedArrayBuffer && buffer instanceof SharedArrayBuffer,
  };
}

function materializeBytes(meta: BytesMeta, forceCopy: boolean): Uint8Array {
  const plainView = new Uint8Array(meta.buffer, meta.byteOffset, meta.byteLength);
  if (forceCopy || meta.isShared) {
    const copy = new Uint8Array(meta.byteLength);
    copy.set(plainView);
    return copy;
  }
  return plainView;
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
  if (input === null || input === undefined || typeof input !== 'object') return reject(ERRORS.SUITE);

  const suiteId = readField(input, 'suite');
  const mode = readField(input, 'mode');
  const context = readField(input, 'context');
  const message = readField(input, 'message');
  const publicKey = readField(input, 'publicKey');
  const signature = readField(input, 'signature');

  const suite = typeof suiteId === 'string' ? getSuite(suiteId) : null;
  if (!suite) return reject(ERRORS.SUITE);
  if (typeof mode !== 'string' || !MODES.includes(mode as Mode)) return reject(ERRORS.MODE);
  if (context === undefined || context === null) return reject(ERRORS.CONTEXT);
  const ctxMeta = inspectBytes(context);
  if (!ctxMeta) return reject(ERRORS.INPUT_TYPE);
  if (ctxMeta.byteLength < CONTEXT_MIN || ctxMeta.byteLength > CONTEXT_MAX) return reject(ERRORS.CONTEXT);

  const msgMeta = inspectBytes(message);
  const pkMeta = inspectBytes(publicKey);
  const sigMeta = inspectBytes(signature);
  if (!msgMeta || !pkMeta || !sigMeta) return reject(ERRORS.INPUT_TYPE);
  if (pkMeta.byteLength !== suite.publicKeyLength) return reject(ERRORS.PUBKEY_LENGTH);
  if (sigMeta.byteLength !== suite.signatureLength) return reject(ERRORS.SIG_LENGTH);

  const ctxBytes = materializeBytes(ctxMeta, true);
  const msgBytes = materializeBytes(msgMeta, false);
  const pkBytes = materializeBytes(pkMeta, true);
  const sigBytes = materializeBytes(sigMeta, true);

  const { classical, pq } = suite;
  const cPk = pkBytes.subarray(0, classical.publicKeyLength);
  const qPk = pkBytes.subarray(classical.publicKeyLength);
  const cSig = sigBytes.subarray(0, classical.signatureLength);
  const qSig = sigBytes.subarray(classical.signatureLength);

  const pkOk = safely(() => classical.checkPublicKey(cPk));
  if (pkOk === null) return reject(ERRORS.INTERNAL);
  if (!pkOk) return reject(ERRORS.CLASSICAL_PUBKEY);

  const sigOk = safely(() => classical.checkSignature(cSig));
  if (sigOk === null) return reject(ERRORS.INTERNAL);
  if (!sigOk) return reject(ERRORS.CLASSICAL_SIG_ENCODING);

  const m = mode as Mode;
  const signed = buildSignedMessage(suite.id, m, ctxBytes, msgBytes);

  // Both components are always evaluated; neither result short-circuits the other.
  const cOk = safely(() => classical.verify(cSig, signed, cPk));
  const qOk = safely(() => pq.verify(m, qSig, signed, qPk, ctxBytes));

  if (cOk === null || qOk === null) return reject(ERRORS.INTERNAL, cOk === true, qOk === true);
  if (cOk && qOk) return Object.freeze({ valid: true, error: null, classical: true, pq: true });
  if (!cOk && !qOk) return reject(ERRORS.BOTH_INVALID);
  return cOk ? reject(ERRORS.PQ_INVALID, true, false) : reject(ERRORS.CLASSICAL_INVALID, false, true);
}
