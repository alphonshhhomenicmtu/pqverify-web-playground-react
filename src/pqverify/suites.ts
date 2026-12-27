// Suite definitions. TypeScript port of pqverify v0.1.0 `src/suites.js`.
// Each classical scheme exposes strict encoding checks separately from the
// signature equation, so a malformed input is reported as such and never
// reaches the underlying library's more permissive paths.

import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { bytesToBigIntBE, bytesToBigIntLE, concatBytes, type Mode } from './encoding';

export interface ClassicalScheme {
  name: 'ed25519' | 'secp256k1';
  publicKeyLength: number;
  signatureLength: number;
  checkPublicKey(pk: Uint8Array): boolean;
  checkSignature(sig: Uint8Array): boolean;
  verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): boolean;
  derivePublicKey(sk: Uint8Array): Uint8Array;
  sign(msg: Uint8Array, sk: Uint8Array): Uint8Array;
}

export interface PqScheme {
  name: 'ml-dsa-65' | 'ml-dsa-87';
  publicKeyLength: number;
  signatureLength: number;
  verify(mode: Mode, sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, context: Uint8Array): boolean;
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(mode: Mode, msg: Uint8Array, sk: Uint8Array, context: Uint8Array): Uint8Array;
}

export interface Suite {
  id: SuiteId;
  classical: ClassicalScheme;
  pq: PqScheme;
  publicKeyLength: number;
  signatureLength: number;
}

// ---- Ed25519 (RFC 8032, pure mode, strict cofactorless / non-ZIP-215 rules) ----

export const ED_P = 2n ** 255n - 19n;
export const ED_L = 2n ** 252n + 27742317777372353535851937790883648493n;

const ed25519Scheme: ClassicalScheme = Object.freeze({
  name: 'ed25519' as const,
  publicKeyLength: 32,
  signatureLength: 64,
  checkPublicKey(pk: Uint8Array) {
    if (!(pk instanceof Uint8Array) || pk.length !== 32) return false;
    // Reject non-canonical y (y >= p). Bit 255 is the sign of x and is not part of y.
    const y = bytesToBigIntLE(pk) & (2n ** 255n - 1n);
    if (y >= ED_P) return false;
    try {
      const point = ed25519.Point.fromBytes(pk, false);
      // Small-order keys make "valid" signatures for many messages; refuse them outright.
      if (point.isSmallOrder()) return false;
    } catch {
      return false;
    }
    return true;
  },
  checkSignature(sig: Uint8Array) {
    if (!(sig instanceof Uint8Array) || sig.length !== 64) return false;
    // R must be a canonical encoding (y < p) of a point on the curve, and that
    // point must not have small order. S must be fully reduced (S < L).
    const rBytes = sig.subarray(0, 32);
    const yR = bytesToBigIntLE(rBytes) & (2n ** 255n - 1n);
    if (yR >= ED_P) return false;
    try {
      const R = ed25519.Point.fromBytes(rBytes, false);
      if (R.isSmallOrder()) return false;
    } catch {
      return false;
    }
    const s = bytesToBigIntLE(sig.subarray(32, 64));
    return s < ED_L;
  },
  verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array) {
    if (!(sig instanceof Uint8Array) || sig.length !== 64) return false;
    if (!(msg instanceof Uint8Array)) return false;
    if (!(pk instanceof Uint8Array) || pk.length !== 32) return false;
    const rBytes = sig.subarray(0, 32);
    const s = bytesToBigIntLE(sig.subarray(32, 64));
    if (s >= ED_L) return false;
    const yA = bytesToBigIntLE(pk) & (2n ** 255n - 1n);
    const yR = bytesToBigIntLE(rBytes) & (2n ** 255n - 1n);
    if (yA >= ED_P || yR >= ED_P) return false;
    try {
      const A = ed25519.Point.fromBytes(pk, false);
      const R = ed25519.Point.fromBytes(rBytes, false);
      if (A.isSmallOrder() || R.isSmallOrder()) return false;
      // Strict cofactorless RFC 8032 §5.1.7 verification: [S]B == R + [k]A (no clearCofactor()).
      // Rejects torsion-perturbed R + T and A + T signatures that cofactored verify() accepts,
      // matching Go crypto/ed25519 and Rust ed25519-dalek::verify_strict.
      const k = bytesToBigIntLE(sha512(concatBytes(rBytes, pk, msg))) % ED_L;
      const SB = ed25519.Point.BASE.multiplyUnsafe(s);
      const RkA = R.add(A.multiplyUnsafe(k));
      return RkA.equals(SB);
    } catch {
      return false;
    }
  },
  derivePublicKey(sk: Uint8Array) {
    return ed25519.getPublicKey(sk);
  },
  sign(msg: Uint8Array, sk: Uint8Array) {
    return ed25519.sign(msg, sk);
  },
});

// ---- secp256k1 ECDSA over SHA-256(M'), compact r||s, low-S only ----

export const K1_N = secp256k1.Point.CURVE().n;
export const K1_HALF_N = K1_N >> 1n;

const secp256k1Scheme: ClassicalScheme = Object.freeze({
  name: 'secp256k1' as const,
  publicKeyLength: 33,
  signatureLength: 64,
  checkPublicKey(pk: Uint8Array) {
    if (!(pk instanceof Uint8Array) || pk.length !== 33) return false;
    // Compressed SEC1 only. Uncompressed and hybrid (0x06/0x07) encodings are refused.
    if (pk[0] !== 0x02 && pk[0] !== 0x03) return false;
    try {
      secp256k1.Point.fromBytes(pk).assertValidity();
    } catch {
      return false;
    }
    return true;
  },
  checkSignature(sig: Uint8Array) {
    if (!(sig instanceof Uint8Array) || sig.length !== 64) return false;
    const r = bytesToBigIntBE(sig.subarray(0, 32));
    const s = bytesToBigIntBE(sig.subarray(32, 64));
    if (r < 1n || r >= K1_N) return false;
    if (s < 1n || s > K1_HALF_N) return false; // low-S rule removes (r, n - s) malleability
    return true;
  },
  verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array) {
    return secp256k1.verify(sig, sha256(msg), pk, { prehash: false, lowS: true, format: 'compact' });
  },
  derivePublicKey(sk: Uint8Array) {
    return secp256k1.getPublicKey(sk, true);
  },
  sign(msg: Uint8Array, sk: Uint8Array) {
    // RFC 6979 deterministic nonces, low-S normalised.
    return secp256k1.sign(sha256(msg), sk, { prehash: false, lowS: true, format: 'compact' });
  },
});

// ---- ML-DSA (FIPS 204). Pure mode uses ML-DSA; prehash mode uses HashML-DSA with SHA-512. ----

function pqScheme(name: PqScheme['name'], impl: typeof ml_dsa65): PqScheme {
  const hashed = impl.prehash(sha512);
  const pick = (mode: Mode) => {
    if (mode === 'pure') return impl;
    if (mode === 'prehash') return hashed;
    throw new TypeError(`unknown mode: ${String(mode)}`);
  };
  return Object.freeze({
    name,
    publicKeyLength: impl.lengths.publicKey as number,
    signatureLength: impl.lengths.signature as number,
    verify(mode: Mode, sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, context: Uint8Array) {
      return pick(mode).verify(sig, msg, pk, { context });
    },
    keygen(seed: Uint8Array) {
      return impl.keygen(seed);
    },
    sign(mode: Mode, msg: Uint8Array, sk: Uint8Array, context: Uint8Array) {
      // extraEntropy: false gives the deterministic FIPS 204 variant, which keeps output reproducible.
      return pick(mode).sign(msg, sk, { context, extraEntropy: false });
    },
  });
}

const mlDsa65 = pqScheme('ml-dsa-65', ml_dsa65);
const mlDsa87 = pqScheme('ml-dsa-87', ml_dsa87);

export const SUITE_IDS = ['pqverify-v1/ed25519+ml-dsa-65', 'pqverify-v1/secp256k1+ml-dsa-87'] as const;
export type SuiteId = (typeof SUITE_IDS)[number];
export const MODES: readonly Mode[] = Object.freeze(['pure', 'prehash'] as Mode[]);

function suite(id: SuiteId, classical: ClassicalScheme, pq: PqScheme): Suite {
  return Object.freeze({
    id,
    classical,
    pq,
    publicKeyLength: classical.publicKeyLength + pq.publicKeyLength,
    signatureLength: classical.signatureLength + pq.signatureLength,
  });
}

export const SUITES: Readonly<Record<SuiteId, Suite>> = Object.freeze({
  'pqverify-v1/ed25519+ml-dsa-65': suite('pqverify-v1/ed25519+ml-dsa-65', ed25519Scheme, mlDsa65),
  'pqverify-v1/secp256k1+ml-dsa-87': suite('pqverify-v1/secp256k1+ml-dsa-87', secp256k1Scheme, mlDsa87),
});

export function getSuite(id: string): Suite | null {
  return Object.prototype.hasOwnProperty.call(SUITES, id) ? SUITES[id as SuiteId] : null;
}

export function isSuiteId(id: string): id is SuiteId {
  return getSuite(id) !== null;
}
