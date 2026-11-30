import { utf8Bytes, type Mode } from '../pqverify/encoding';
import { getSuite, type SuiteId } from '../pqverify/suites';
import { keygen, signHybrid, vectorSeed, type HybridKeys } from '../pqverify/sign';

/**
 * Everything the verifier sees. `suite` and `mode` are plain strings so the
 * workbench can hold deliberately invalid values (unknown suite, unknown mode).
 */
export interface Bundle {
  label: string;
  source: 'demo' | 'vector' | 'attack';
  vectorId?: string;
  suite: string;
  mode: string;
  context: Uint8Array;
  message: Uint8Array;
  publicKey: Uint8Array;
  signature: Uint8Array;
}

export const DEFAULT_SUITE: SuiteId = 'pqverify-v1/ed25519+ml-dsa-65';
export const DEFAULT_CONTEXT = 'org.example.release-signing/v1';
export const DEFAULT_MESSAGE = 'pqverify-1.0.0.tar.gz sha256=9f2b0c5a\n';

const keyCache = new Map<string, HybridKeys>();

/**
 * Demo keys derived from the same fixed seeds as the published vectors, so a
 * demo signature over the vector payload is byte-identical to the vector.
 */
export function demoKeys(suiteId: SuiteId, who: 'victim' | 'attacker' = 'victim'): HybridKeys {
  const cacheKey = `${suiteId}|${who}`;
  let keys = keyCache.get(cacheKey);
  if (!keys) {
    keys = keygen(suiteId, vectorSeed(who));
    keyCache.set(cacheKey, keys);
  }
  return keys;
}

/** Sign (suite, mode, context, message) with the demo key and return a bundle that verifies. */
export function signDemoBundle(suiteId: SuiteId, mode: Mode, context: Uint8Array, message: Uint8Array): Bundle {
  const keys = demoKeys(suiteId);
  return {
    label: 'Signed with demo key',
    source: 'demo',
    suite: suiteId,
    mode,
    context: Uint8Array.from(context),
    message: Uint8Array.from(message),
    publicKey: Uint8Array.from(keys.publicKey),
    signature: signHybrid(keys, mode, context, message),
  };
}

export function initialBundle(): Bundle {
  return signDemoBundle(DEFAULT_SUITE, 'pure', utf8Bytes(DEFAULT_CONTEXT), utf8Bytes(DEFAULT_MESSAGE));
}

/** The byte boundary between the classical and PQ halves, if the suite is known. */
export function splitPoints(suite: string): { pk: number; sig: number } | null {
  const s = getSuite(suite);
  return s ? { pk: s.classical.publicKeyLength, sig: s.classical.signatureLength } : null;
}

/** Offsets where two byte strings differ (including length differences), capped for display. */
export function diffOffsets(a: Uint8Array, b: Uint8Array, cap = 4096): number[] {
  const out: number[] = [];
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n && out.length < cap; i++) if (a[i] !== b[i]) out.push(i);
  return out;
}
