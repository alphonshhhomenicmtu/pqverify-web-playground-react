// The published pqverify-v1 vector file, bundled verbatim (src/data/pqverify-v1.json
// is a byte-for-byte copy of pqverify/vectors/pqverify-v1.json). It is bundled rather
// than fetched because the production CSP sets connect-src 'none'.

import doc from '../data/pqverify-v1.json';
import { hexToBytes } from '../pqverify/encoding';
import { verifyHybrid, type ErrorCode, type VerifyResult } from '../pqverify/verify';
import type { Bundle } from './bundle';

export interface VectorRecord {
  id: string;
  suite: string;
  mode: string;
  context_hex: string;
  message_hex: string;
  public_key_hex: string;
  signature_hex: string;
  signed_message_hex?: string;
  hashml_dsa_digest_hex?: string;
  expected: { valid: boolean; error: ErrorCode | null };
  comment: string;
}

export interface VectorFile {
  format: string;
  version: number;
  description: string;
  vectors: VectorRecord[];
}

export const VECTOR_FILE = doc as VectorFile;
export const VECTORS: readonly VectorRecord[] = VECTOR_FILE.vectors;

export const CATEGORIES = [
  'Valid',
  'Binding',
  'One half forged',
  'Stripping',
  'Length and shape',
  'Ed25519 strict encoding',
  'secp256k1 strict encoding',
  'Cross-suite',
] as const;
export type Category = (typeof CATEGORIES)[number];

const BINDING = new Set([
  'tampered-payload',
  'tampered-payload-prehash',
  'swapped-context',
  'pure-sig-as-prehash',
  'prehash-sig-as-pure',
  'prehash-pq-uses-pure-mldsa',
  'pure-pq-uses-hashmldsa',
]);
const FORGED = new Set([
  'classical-forged',
  'pq-forged',
  'both-forged',
  'wrong-public-key',
  'mixed-public-key',
  'classical-zeroed-r',
  'pq-bitflip',
  'pq-hint-garbage',
]);

/** Map a vector id onto the coverage groups listed in the pqverify README. */
export function categorize(id: string): Category {
  const [group, name = ''] = id.split('/');
  if (group === 'cross-suite') return 'Cross-suite';
  if (name.startsWith('valid-')) return 'Valid';
  if (BINDING.has(name)) return 'Binding';
  if (FORGED.has(name)) return 'One half forged';
  if (name.endsWith('-domain-stripped')) return 'Stripping';
  if (name.startsWith('ed25519-')) return 'Ed25519 strict encoding';
  if (name.startsWith('secp256k1-')) return 'secp256k1 strict encoding';
  return 'Length and shape';
}

const REQUIRED_VECTOR_KEYS = ['id', 'suite', 'mode', 'context_hex', 'message_hex', 'public_key_hex', 'signature_hex'] as const;

export function decodeVector(v: VectorRecord): Bundle {
  if (!v || typeof v !== 'object' || Array.isArray(v)) {
    throw new Error('vector entry must be an object');
  }
  for (const key of REQUIRED_VECTOR_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(v, key)) {
      throw new Error(`vector ${(v as Partial<VectorRecord>).id ?? '?'}: missing field "${key}"`);
    }
  }
  if (typeof v.id !== 'string' || typeof v.suite !== 'string' || typeof v.mode !== 'string') {
    throw new Error('vector id, suite, and mode must be strings');
  }
  return {
    label: v.id,
    source: 'vector',
    vectorId: v.id,
    suite: v.suite,
    mode: v.mode,
    context: hexToBytes(v.context_hex),
    message: hexToBytes(v.message_hex),
    publicKey: hexToBytes(v.public_key_hex),
    signature: hexToBytes(v.signature_hex),
  };
}

export interface VectorRun {
  id: string;
  pass: boolean;
  actual: VerifyResult;
}

/** Run one vector through the verifier; pass means both `valid` and `error` match. */
export function runVector(v: VectorRecord): VectorRun {
  const actual = verifyHybrid(decodeVector(v));
  return { id: v.id, pass: actual.valid === v.expected.valid && actual.error === v.expected.error, actual };
}

export interface VectorSummary {
  total: number;
  valid: number;
  invalid: number;
  bySuite: Record<string, number>;
  byError: Record<string, number>;
  byCategory: Record<Category, number>;
}

export function summarize(vectors: readonly VectorRecord[] = VECTORS): VectorSummary {
  const bySuite: Record<string, number> = Object.create(null);
  const byError: Record<string, number> = Object.create(null);
  const byCategory = Object.fromEntries(CATEGORIES.map((c) => [c, 0])) as Record<Category, number>;
  let valid = 0;
  for (const v of vectors) {
    if (v.expected.valid) valid++;
    bySuite[v.suite] = (bySuite[v.suite] ?? 0) + 1;
    const key = v.expected.error ?? 'valid';
    byError[key] = (byError[key] ?? 0) + 1;
    byCategory[categorize(v.id)]++;
  }
  return { total: vectors.length, valid, invalid: vectors.length - valid, bySuite, byError, byCategory };
}

export const VECTOR_SUMMARY = summarize();
