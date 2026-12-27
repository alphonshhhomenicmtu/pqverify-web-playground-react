// Deterministic demo signer. TypeScript port of pqverify v0.1.0 `src/sign.js`.
// The playground uses it to produce real signatures from the same fixed seeds
// the published vectors use. It is NOT a key management tool: never use it for real keys.

import { sha256 } from '@noble/hashes/sha2.js';
import { buildSignedMessage, concatBytes, CONTEXT_MAX, CONTEXT_MIN, utf8Bytes, type Mode } from './encoding';
import { getSuite, MODES, type Suite } from './suites';

export interface HybridKeys {
  suite: Suite;
  classicalSecret: Uint8Array;
  classicalPublic: Uint8Array;
  pqSecret: Uint8Array;
  pqPublic: Uint8Array;
  publicKey: Uint8Array;
}

function deriveSeed(label: string, seed: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8Bytes(`pqverify-v1/${label}`), seed));
}

/** The seeds used by the pqverify vector generator. */
export function vectorSeed(label: 'victim' | 'attacker'): Uint8Array {
  return sha256(utf8Bytes(`pqverify-v1/vector-seed/${label}`));
}

/** Derive a hybrid key pair from a 32-byte seed. */
export function keygen(suiteId: string, seed: Uint8Array): HybridKeys {
  const suite = getSuite(suiteId);
  if (!suite) throw new Error(`unknown suite: ${suiteId}`);
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('seed must be 32 bytes');
  const classicalSecret = deriveSeed('classical', seed);
  const pqKeys = suite.pq.keygen(deriveSeed('pq', seed));
  const classicalPublic = suite.classical.derivePublicKey(classicalSecret);
  return {
    suite,
    classicalSecret,
    classicalPublic,
    pqSecret: pqKeys.secretKey,
    pqPublic: pqKeys.publicKey,
    publicKey: concatBytes(classicalPublic, pqKeys.publicKey),
  };
}

/** Sign only the classical component over an arbitrary byte string. */
export function signClassicalRaw(keys: HybridKeys, bytes: Uint8Array): Uint8Array {
  return keys.suite.classical.sign(bytes, keys.classicalSecret);
}

/** Sign only the PQ component over an arbitrary byte string. */
export function signPqRaw(keys: HybridKeys, mode: Mode, bytes: Uint8Array, context: Uint8Array): Uint8Array {
  return keys.suite.pq.sign(mode, bytes, keys.pqSecret, context);
}

/** Produce the two components of a hybrid signature. */
export function signComponents(keys: HybridKeys, mode: Mode, context: Uint8Array, message: Uint8Array) {
  if (!keys || !keys.suite) throw new TypeError('keys must be a keygen() object');
  if (typeof mode !== 'string' || !MODES.includes(mode)) throw new Error(`unknown mode: ${mode}`);
  if (!(context instanceof Uint8Array)) throw new TypeError('context must be a Uint8Array');
  if (context.length < CONTEXT_MIN || context.length > CONTEXT_MAX) throw new Error('context must be 1..255 bytes');
  if (!(message instanceof Uint8Array)) throw new TypeError('message must be a Uint8Array');
  const signed = buildSignedMessage(keys.suite.id, mode, context, message);
  return {
    classical: signClassicalRaw(keys, signed),
    pq: signPqRaw(keys, mode, signed, context),
  };
}

/** Produce a full hybrid signature: classical_sig || pq_sig. */
export function signHybrid(keys: HybridKeys, mode: Mode, context: Uint8Array, message: Uint8Array): Uint8Array {
  const { classical, pq } = signComponents(keys, mode, context, message);
  return concatBytes(classical, pq);
}
