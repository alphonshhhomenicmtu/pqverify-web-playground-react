export type SuiteId =
  | 'pqverify-v1/ed25519+ml-dsa-65'
  | 'pqverify-v1/secp256k1+ml-dsa-87';

export type VerifyMode = 'pure' | 'prehash';

export interface SuiteSpec {
  id: SuiteId;
  shortName: string;
  classicalName: string;
  classicalSpec: string;
  pqName: string;
  pqSpec: string;
  nistLevel: string;
  classicalPkLen: number;
  pqPkLen: number;
  hybridPkLen: number;
  classicalSigLen: number;
  pqSigLen: number;
  hybridSigLen: number;
  mldsaCTildeLen: number;
  mldsaZLen: number;
  mldsaHintLen: number;
}

export const SUITES: Record<SuiteId, SuiteSpec> = {
  'pqverify-v1/ed25519+ml-dsa-65': {
    id: 'pqverify-v1/ed25519+ml-dsa-65',
    shortName: 'Ed25519 + ML-DSA-65',
    classicalName: 'Ed25519',
    classicalSpec: 'RFC 8032 strict (ZIP-215 / canonical R & S, no small-order keys)',
    pqName: 'ML-DSA-65',
    pqSpec: 'FIPS 204 Category 3 (Dilithium3)',
    nistLevel: 'NIST Level 3 (192-bit)',
    classicalPkLen: 32,
    pqPkLen: 1952,
    hybridPkLen: 1984,
    classicalSigLen: 64,
    pqSigLen: 3309,
    hybridSigLen: 3373,
    mldsaCTildeLen: 48,
    mldsaZLen: 3200,
    mldsaHintLen: 61,
  },
  'pqverify-v1/secp256k1+ml-dsa-87': {
    id: 'pqverify-v1/secp256k1+ml-dsa-87',
    shortName: 'secp256k1 + ML-DSA-87',
    classicalName: 'ECDSA secp256k1',
    classicalSpec: 'Compressed SEC1 33 B pubkey, raw 64 B r||s, strict low-S (s <= n/2)',
    pqName: 'ML-DSA-87',
    pqSpec: 'FIPS 204 Category 5 (Dilithium5)',
    nistLevel: 'NIST Level 5 (256-bit)',
    classicalPkLen: 33,
    pqPkLen: 2592,
    hybridPkLen: 2625,
    classicalSigLen: 64,
    pqSigLen: 4627,
    hybridSigLen: 4691,
    mldsaCTildeLen: 64,
    mldsaZLen: 4480,
    mldsaHintLen: 83,
  },
};

export const SUITE_LIST: SuiteSpec[] = [
  SUITES['pqverify-v1/ed25519+ml-dsa-65'],
  SUITES['pqverify-v1/secp256k1+ml-dsa-87'],
];

// Domain separation prefix: ASCII "PQVERIFY-V1"
export const DOMAIN_PREFIX = new Uint8Array([
  0x50, 0x51, 0x56, 0x45, 0x52, 0x49, 0x46, 0x59, 0x2d, 0x56, 0x31,
]);

// ASN.1 DER encoding of OID 2.16.840.1.101.3.4.2.3 (id-sha512)
export const DER_OID_SHA512 = new Uint8Array([
  0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
]);

// Ed25519 field prime p = 2^255 - 19
export const ED25519_P = (1n << 255n) - 19n;

// Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493
export const ED25519_L =
  (1n << 252n) + 27742317777372353535851937790883648493n;

// Known RFC 8032 small-order compressed Ed25519 points (identity + order 2/4/8 torsion)
export const ED25519_SMALL_ORDER_POINTS_HEX = new Set<string>([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
]);

// secp256k1 curve order n and half-order n/2 for low-S enforcement
export const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const SECP256K1_HALF_N = SECP256K1_N >> 1n;
export const SECP256K1_P =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;

export type SegmentColor =
  | 'domain'
  | 'suite'
  | 'mode'
  | 'context'
  | 'body'
  | 'oid'
  | 'hash'
  | 'error';

export interface FramingSegment {
  id: string;
  label: string;
  description: string;
  bytes: Uint8Array;
  offset: number;
  color: SegmentColor;
}

export interface FramingBreakdown {
  valid: boolean;
  errorCode?: string;
  errorMessage?: string;
  mPrime: Uint8Array;
  mPrimeSegments: FramingSegment[];
  sha512Message: Uint8Array;
  sha512MPrime: Uint8Array;
  mDoublePrime: Uint8Array;
  mDoublePrimeSegments: FramingSegment[];
  /** What an incorrect implementation produces if it passes SHA-512(message) into HashML-DSA instead of SHA-512(M') */
  brokenHashMldsaMdp: Uint8Array;
  brokenHashMldsaSegments: FramingSegment[];
  divergenceOffset: number;
}

export type HalfStatus = 'PASSED' | 'FAILED' | 'SKIPPED';

export type VerificationStageId =
  | 'framing'
  | 'wire_length'
  | 'classical'
  | 'pq_mldsa';

export interface StageTrace {
  id: VerificationStageId;
  title: string;
  status: HalfStatus;
  detail: string;
  errorCode?: string;
}

export interface VerificationResult {
  verified: boolean;
  verdict: 'VERIFIED' | 'REJECTED';
  classicalStatus: HalfStatus;
  pqStatus: HalfStatus;
  failedStage: VerificationStageId | null;
  errorCode: string | null;
  reason: string;
  stages: StageTrace[];
  mutatedPkOffsets: number[];
  mutatedSigOffsets: number[];
}

export type PqSigningFlavor =
  | 'expected'
  | 'pure-mldsa-in-prehash'
  | 'hash-mldsa-in-pure'
  | 'prehash-raw-message-digest'
  | 'invalid-hint-encoding'
  | 'malformed-t1-pk';

export interface HybridBundle {
  label: string;
  vectorId?: string;
  /** Suite supplied out-of-band to verifier */
  suiteId: SuiteId;
  /** Optional invalid suite override for negative vector testing */
  rawSuiteOverride?: string;
  /** Verifier mode ('pure' = 0x00, 'prehash' = 0x01) */
  mode: VerifyMode;
  /** Optional invalid mode byte override (e.g., 0x02, 0xFF) */
  rawModeOverride?: number;
  /** Verifier context bytes (1..255 required) */
  context: Uint8Array;
  /** Verifier message bytes */
  message: Uint8Array;
  /** Wire bytes: classical_pk || pq_pk (zero length prefixes) */
  publicKey: Uint8Array;
  /** Wire bytes: classical_sig || pq_sig (zero length prefixes) */
  signature: Uint8Array;

  /** Reference baseline that the valid signature was originally generated over */
  baseline: {
    suiteId: SuiteId;
    mode: VerifyMode;
    context: Uint8Array;
    message: Uint8Array;
    publicKey: Uint8Array;
    signature: Uint8Array;
  };

  /** Optional PQ-side signing flavor fault (for interop confusion vectors) */
  pqFlavor?: PqSigningFlavor;
  /** Human-readable active tamper annotations */
  activeTampers: string[];
}

export type VectorCategory =
  | 'Valid (Pure & Prehash)'
  | 'Context & Framing'
  | 'Wire Length & Boundaries'
  | 'Classical Canonicality & Curves'
  | 'Post-Quantum ML-DSA'
  | 'Mode & HashML-DSA Interop'
  | 'Context Swap & Substitution';

export interface TestVectorMeta {
  index: number;
  id: string;
  title: string;
  category: VectorCategory;
  suiteId: SuiteId;
  mode: VerifyMode;
  expectedValid: boolean;
  expectedClassical: HalfStatus;
  expectedPq: HalfStatus;
  expectedStage: VerificationStageId | null;
  expectedErrorCode: string | null;
  summary: string;
  buildBundle: () => HybridBundle;
}
