import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import { categorize, runVector, summarize, VECTOR_FILE, VECTORS } from '../src/lib/vectors';
import { ERROR_CODES } from '../src/pqverify/verify';
import { buildSignedMessage, hexToBytes, bytesToHex } from '../src/pqverify/encoding';
import { sha512 } from '@noble/hashes/sha2.js';

describe('bundled vector file', () => {
  test('is the published pqverify-v1 format', () => {
    expect(VECTOR_FILE.format).toBe('pqverify-test-vectors');
    expect(VECTOR_FILE.version).toBe(1);
  });

  test('summary: 79 vectors, 10 valid and 69 invalid, 39 + 38 + 2 cross-suite', () => {
    const s = summarize();
    expect(s.total).toBe(79);
    expect(s.valid).toBe(10);
    expect(s.invalid).toBe(69);
    expect(s.bySuite['pqverify-v1/ed25519+ml-dsa-65']).toBe(39);
    expect(s.bySuite['pqverify-v1/secp256k1+ml-dsa-87']).toBe(39); // 38 own + the cross-suite case
    expect(s.bySuite['pqverify-v1/ed25519+ml-dsa-44']).toBe(1); // unknown-suite case
  });

  test('expected error histogram matches the file', () => {
    expect(summarize().byError).toEqual({
      valid: 10,
      E_BOTH_INVALID: 15,
      E_PQ_INVALID: 14,
      E_CLASSICAL_SIG_ENCODING: 10,
      E_SIG_LENGTH: 8,
      E_PUBKEY_LENGTH: 6,
      E_CLASSICAL_PUBKEY: 5,
      E_CLASSICAL_INVALID: 4,
      E_CONTEXT: 4,
      E_MODE: 2,
      E_SUITE: 1,
    });
  });

  test('every expected error is one of the 12 spec codes', () => {
    for (const v of VECTORS) {
      if (v.expected.valid) expect(v.expected.error).toBeNull();
      else expect(ERROR_CODES).toContain(v.expected.error);
    }
  });

  test('ids are unique and every vector falls into a README coverage group', () => {
    expect(new Set(VECTORS.map((v) => v.id)).size).toBe(VECTORS.length);
    const s = summarize();
    expect(s.byCategory).toEqual({
      Valid: 10,
      Binding: 14,
      'One half forged': 16,
      Stripping: 4,
      'Length and shape': 20,
      'Ed25519 strict encoding': 7,
      'secp256k1 strict encoding': 6,
      'Cross-suite': 2,
    });
    expect(categorize('ed25519+ml-dsa-65/ed25519-small-order-r')).toBe('Ed25519 strict encoding');
  });

  test('is byte-identical to the pqverify repository copy when it is checked out next door', () => {
    let upstream: string;
    try {
      upstream = readFileSync(new URL('../../../vectors/pqverify-v1.json', import.meta.url), 'utf8');
    } catch {
      return; // standalone checkout: nothing to compare against
    }
    const local = readFileSync(new URL('../src/data/pqverify-v1.json', import.meta.url), 'utf8');
    expect(local).toBe(upstream);
  });
});

describe('TypeScript verifier against the published vectors', () => {
  test.each(VECTORS.map((v) => [v.id, v] as const))('%s', (_id, v) => {
    const run = runVector(v);
    expect(run.actual.error).toBe(v.expected.error);
    expect(run.actual.valid).toBe(v.expected.valid);
    expect(run.pass).toBe(true);
  });

  test("valid vectors: M' and SHA-512(M') match the informational fields", () => {
    for (const v of VECTORS.filter((x) => x.expected.valid)) {
      const m = buildSignedMessage(v.suite, v.mode as 'pure' | 'prehash', hexToBytes(v.context_hex), hexToBytes(v.message_hex));
      expect(bytesToHex(m)).toBe(v.signed_message_hex);
      if (v.mode === 'prehash') expect(bytesToHex(sha512(m))).toBe(v.hashml_dsa_digest_hex);
      else expect(v.hashml_dsa_digest_hex).toBeUndefined();
    }
  });
});
