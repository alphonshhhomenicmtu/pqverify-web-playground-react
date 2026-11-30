import {
  concatBytes,
  createDeterministicValidBundle,
  deterministicBytes,
  hexToBytes,
  readBigIntBE,
  utf8ToBytes,
  writeBigIntBE,
  writeBigIntLE,
} from './engine';
import {
  ED25519_L,
  ED25519_P,
  HybridBundle,
  SECP256K1_N,
  SUITES,
  SuiteId,
  TestVectorMeta,
  VerifyMode,
} from './specs';

const ED: SuiteId = 'pqverify-v1/ed25519+ml-dsa-65';
const SECP: SuiteId = 'pqverify-v1/secp256k1+ml-dsa-87';

function makeValidBase(
  seed: string,
  suiteId: SuiteId,
  mode: VerifyMode,
  ctxStr = 'pqverify-v1-vector',
  msgBytes: Uint8Array = utf8ToBytes('pqverify deterministic FIPS 204 test message'),
  vectorId?: string,
  title?: string,
): HybridBundle {
  return createDeterministicValidBundle({
    seed,
    label: title ?? `${SUITES[suiteId].shortName} (${mode})`,
    vectorId,
    suiteId,
    mode,
    context: utf8ToBytes(ctxStr),
    message: msgBytes,
  });
}

function buildAllVectors(): TestVectorMeta[] {
  const list: TestVectorMeta[] = [];
  let idx = 1;

  const push = (v: Omit<TestVectorMeta, 'index'>) => {
    list.push({ ...v, index: idx++ });
  };

  // =========================================================================
  // 1. VALID VECTORS (10 total: 5 Ed25519+ML-DSA-65, 5 secp256k1+ML-DSA-87)
  // =========================================================================
  push({
    id: 'v01-ed25519-ml-dsa-65-pure-basic',
    title: 'Ed25519+ML-DSA-65 pure basic message',
    category: 'Valid (Pure & Prehash)',
    suiteId: ED,
    mode: 'pure',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: 'Valid pure-mode (0x00) hybrid bundle with 1984 B PK and 3373 B signature.',
    buildBundle: () =>
      makeValidBase(
        'v01',
        ED,
        'pure',
        'pqverify-test-v1',
        utf8ToBytes('hello post-quantum world'),
        'v01-ed25519-ml-dsa-65-pure-basic',
        'v01 · Ed25519+ML-DSA-65 pure basic',
      ),
  });

  push({
    id: 'v02-ed25519-ml-dsa-65-pure-empty-msg',
    title: 'Ed25519+ML-DSA-65 pure empty message (0 B)',
    category: 'Valid (Pure & Prehash)',
    suiteId: ED,
    mode: 'pure',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: 'Zero-byte message payload is valid as long as context is 1–255 bytes.',
    buildBundle: () =>
      makeValidBase(
        'v02',
        ED,
        'pure',
        'empty-payload-check',
        new Uint8Array(0),
        'v02-ed25519-ml-dsa-65-pure-empty-msg',
        'v02 · Ed25519+ML-DSA-65 pure empty message',
      ),
  });

  push({
    id: 'v03-ed25519-ml-dsa-65-pure-max-ctx',
    title: 'Ed25519+ML-DSA-65 pure max context (255 B)',
    category: 'Valid (Pure & Prehash)',
    suiteId: ED,
    mode: 'pure',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: 'Boundary test with maximum 255-byte context (u8(len(ctx)) = 0xFF).',
    buildBundle: () =>
      makeValidBase(
        'v03',
        ED,
        'pure',
        'c'.repeat(255),
        utf8ToBytes('max-context-boundary-ed25519'),
        'v03-ed25519-ml-dsa-65-pure-max-ctx',
        'v03 · Ed25519+ML-DSA-65 max 255 B context',
      ),
  });

  push({
    id: 'v04-ed25519-ml-dsa-65-prehash-basic',
    title: 'Ed25519+ML-DSA-65 prehash basic (HashML-DSA)',
    category: 'Valid (Pure & Prehash)',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: "Prehash mode (0x01): M' embeds SHA-512(msg) and HashML-DSA signs SHA-512(M').",
    buildBundle: () =>
      makeValidBase(
        'v04',
        ED,
        'prehash',
        'pqverify-prehash-v1',
        utf8ToBytes('deterministic prehash payload for ed25519+ml-dsa-65'),
        'v04-ed25519-ml-dsa-65-prehash-basic',
        'v04 · Ed25519+ML-DSA-65 prehash basic',
      ),
  });

  push({
    id: 'v05-ed25519-ml-dsa-65-prehash-binary',
    title: 'Ed25519+ML-DSA-65 prehash 1024 B binary artifact',
    category: 'Valid (Pure & Prehash)',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: 'Valid prehash signature over a 1024-byte deterministic binary blob.',
    buildBundle: () =>
      makeValidBase(
        'v05',
        ED,
        'prehash',
        'artifact-release-2026',
        deterministicBytes('v05-artifact', 1024),
        'v05-ed25519-ml-dsa-65-prehash-binary',
        'v05 · Ed25519+ML-DSA-65 prehash 1024 B binary',
      ),
  });

  push({
    id: 'v06-secp256k1-ml-dsa-87-pure-basic',
    title: 'secp256k1+ML-DSA-87 pure basic (low-S)',
    category: 'Valid (Pure & Prehash)',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: 'Valid pure-mode secp256k1 (33 B SEC1, low-S) + ML-DSA-87 (2625 B PK, 4691 B sig).',
    buildBundle: () =>
      makeValidBase(
        'v06',
        SECP,
        'pure',
        'pqverify-test-v1',
        utf8ToBytes('hello secp256k1 + ml-dsa-87'),
        'v06-secp256k1-ml-dsa-87-pure-basic',
        'v06 · secp256k1+ML-DSA-87 pure basic',
      ),
  });

  push({
    id: 'v07-secp256k1-ml-dsa-87-pure-empty-msg',
    title: 'secp256k1+ML-DSA-87 pure empty message (0 B)',
    category: 'Valid (Pure & Prehash)',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: 'Valid zero-byte payload under secp256k1+ML-DSA-87 pure mode.',
    buildBundle: () =>
      makeValidBase(
        'v07',
        SECP,
        'pure',
        'empty-payload-check',
        new Uint8Array(0),
        'v07-secp256k1-ml-dsa-87-pure-empty-msg',
        'v07 · secp256k1+ML-DSA-87 pure empty message',
      ),
  });

  push({
    id: 'v08-secp256k1-ml-dsa-87-pure-max-ctx',
    title: 'secp256k1+ML-DSA-87 pure max context (255 B)',
    category: 'Valid (Pure & Prehash)',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: 'Boundary test with 255-byte context under NIST Level 5 suite.',
    buildBundle: () =>
      makeValidBase(
        'v08',
        SECP,
        'pure',
        'k'.repeat(255),
        utf8ToBytes('max-context-boundary-secp256k1'),
        'v08-secp256k1-ml-dsa-87-pure-max-ctx',
        'v08 · secp256k1+ML-DSA-87 max 255 B context',
      ),
  });

  push({
    id: 'v09-secp256k1-ml-dsa-87-prehash-basic',
    title: 'secp256k1+ML-DSA-87 prehash basic (HashML-DSA)',
    category: 'Valid (Pure & Prehash)',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: "Valid prehash bundle with double-hashed HashML-DSA-87 over SHA-512(M').",
    buildBundle: () =>
      makeValidBase(
        'v09',
        SECP,
        'prehash',
        'pqverify-prehash-v1',
        utf8ToBytes('deterministic secp256k1 prehash message'),
        'v09-secp256k1-ml-dsa-87-prehash-basic',
        'v09 · secp256k1+ML-DSA-87 prehash basic',
      ),
  });

  push({
    id: 'v10-secp256k1-ml-dsa-87-prehash-manifest',
    title: 'secp256k1+ML-DSA-87 prehash 512 B firmware manifest',
    category: 'Valid (Pure & Prehash)',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: true,
    expectedClassical: 'PASSED',
    expectedPq: 'PASSED',
    expectedStage: null,
    expectedErrorCode: null,
    summary: 'Valid prehash signature over a 512-byte binary firmware manifest.',
    buildBundle: () =>
      makeValidBase(
        'v10',
        SECP,
        'prehash',
        'firmware-manifest-v1',
        deterministicBytes('v10-manifest', 512),
        'v10-secp256k1-ml-dsa-87-prehash-manifest',
        'v10 · secp256k1+ML-DSA-87 firmware manifest',
      ),
  });

  // =========================================================================
  // 2. CONTEXT & FRAMING NEGATIVE VECTORS (12 vectors)
  // =========================================================================
  const suiteModes: Array<{ suite: SuiteId; tag: string; mode: VerifyMode }> = [
    { suite: ED, tag: 'ed25519', mode: 'pure' },
    { suite: ED, tag: 'ed25519', mode: 'prehash' },
    { suite: SECP, tag: 'secp256k1', mode: 'pure' },
    { suite: SECP, tag: 'secp256k1', mode: 'prehash' },
  ];

  for (const sm of suiteModes) {
    push({
      id: `neg-empty-context-${sm.tag}-${sm.mode}`,
      title: `Empty context (0 B) — ${sm.tag} ${sm.mode}`,
      category: 'Context & Framing',
      suiteId: sm.suite,
      mode: sm.mode,
      expectedValid: false,
      expectedClassical: 'SKIPPED',
      expectedPq: 'SKIPPED',
      expectedStage: 'framing',
      expectedErrorCode: 'ERR_EMPTY_CONTEXT',
      summary: 'pqverify v1 mandates a non-empty 1–255 B context; 0-byte context fails immediately at Stage 1.',
      buildBundle: () => {
        const b = makeValidBase(`neg-empty-${sm.tag}-${sm.mode}`, sm.suite, sm.mode);
        b.context = new Uint8Array(0);
        b.vectorId = `neg-empty-context-${sm.tag}-${sm.mode}`;
        b.activeTampers = ['Empty context (0 B)'];
        return b;
      },
    });
  }

  for (const sm of suiteModes) {
    push({
      id: `neg-oversized-context-256b-${sm.tag}-${sm.mode}`,
      title: `Oversized context (256 B) — ${sm.tag} ${sm.mode}`,
      category: 'Context & Framing',
      suiteId: sm.suite,
      mode: sm.mode,
      expectedValid: false,
      expectedClassical: 'SKIPPED',
      expectedPq: 'SKIPPED',
      expectedStage: 'framing',
      expectedErrorCode: 'ERR_CONTEXT_TOO_LONG',
      summary: 'Context of 256 bytes exceeds u8(len(context)) and FIPS 204 255-byte ceiling.',
      buildBundle: () => {
        const b = makeValidBase(`neg-256-${sm.tag}-${sm.mode}`, sm.suite, sm.mode);
        b.context = utf8ToBytes('x'.repeat(256));
        b.vectorId = `neg-oversized-context-256b-${sm.tag}-${sm.mode}`;
        b.activeTampers = ['Oversized context (256 B > 255 B max)'];
        return b;
      },
    });
  }

  push({
    id: 'neg-invalid-mode-byte-0x02-ed25519',
    title: 'Invalid mode byte 0x02 — ed25519',
    category: 'Context & Framing',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'framing',
    expectedErrorCode: 'ERR_INVALID_MODE',
    summary: 'Mode byte 0x02 is undefined (only 0x00=pure and 0x01=prehash exist in v1).',
    buildBundle: () => {
      const b = makeValidBase('neg-mode-02', ED, 'pure');
      b.rawModeOverride = 0x02;
      b.vectorId = 'neg-invalid-mode-byte-0x02-ed25519';
      b.activeTampers = ['Invalid mode byte 0x02'];
      return b;
    },
  });

  push({
    id: 'neg-invalid-mode-byte-0xff-secp256k1',
    title: 'Invalid mode byte 0xFF — secp256k1',
    category: 'Context & Framing',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'framing',
    expectedErrorCode: 'ERR_INVALID_MODE',
    summary: 'Reserved mode byte 0xFF rejected prior to M′ finalization.',
    buildBundle: () => {
      const b = makeValidBase('neg-mode-ff', SECP, 'prehash');
      b.rawModeOverride = 0xff;
      b.vectorId = 'neg-invalid-mode-byte-0xff-secp256k1';
      b.activeTampers = ['Invalid mode byte 0xFF'];
      return b;
    },
  });

  push({
    id: 'neg-wrong-suite-length-unknown-v2',
    title: 'Unknown suite ID / wrong suite length (v2 string)',
    category: 'Context & Framing',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'framing',
    expectedErrorCode: 'ERR_UNKNOWN_SUITE',
    summary: 'Out-of-band suite "pqverify-v2/ed25519+ml-dsa-65" fails suite registry lookup.',
    buildBundle: () => {
      const b = makeValidBase('neg-suite-v2', ED, 'pure');
      b.rawSuiteOverride = 'pqverify-v2/ed25519+ml-dsa-65';
      b.vectorId = 'neg-wrong-suite-length-unknown-v2';
      b.activeTampers = ['Unknown suite string (pqverify-v2/...)'];
      return b;
    },
  });

  push({
    id: 'neg-wrong-suite-empty-id',
    title: 'Empty suite ID (0 B length prefix)',
    category: 'Context & Framing',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'framing',
    expectedErrorCode: 'ERR_UNKNOWN_SUITE',
    summary: 'Empty out-of-band suite_id rejected with ERR_UNKNOWN_SUITE.',
    buildBundle: () => {
      const b = makeValidBase('neg-suite-empty', SECP, 'pure');
      b.rawSuiteOverride = '';
      b.vectorId = 'neg-wrong-suite-empty-id';
      b.activeTampers = ['Empty suite_id (0 B)'];
      return b;
    },
  });

  // =========================================================================
  // 3. WIRE LENGTH & BOUNDARY NEGATIVE VECTORS (14 vectors)
  // =========================================================================
  push({
    id: 'neg-pk-truncated-1b-ed25519',
    title: 'Public key truncated by 1 B (1983 B vs 1984 B)',
    category: 'Wire Length & Boundaries',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_PK_TRUNCATED',
    summary: 'Fixed-length wire parser requires exact 1984 B PK for ed25519+ml-dsa-65.',
    buildBundle: () => {
      const b = makeValidBase('neg-pk-t-ed', ED, 'pure');
      b.publicKey = b.publicKey.subarray(0, 1983);
      b.vectorId = 'neg-pk-truncated-1b-ed25519';
      b.activeTampers = ['Truncated PK (1983 B)'];
      return b;
    },
  });

  push({
    id: 'neg-pk-truncated-1b-secp256k1',
    title: 'Public key truncated by 1 B (2624 B vs 2625 B)',
    category: 'Wire Length & Boundaries',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_PK_TRUNCATED',
    summary: 'Fixed-length wire parser requires exact 2625 B PK for secp256k1+ml-dsa-87.',
    buildBundle: () => {
      const b = makeValidBase('neg-pk-t-secp', SECP, 'pure');
      b.publicKey = b.publicKey.subarray(0, 2624);
      b.vectorId = 'neg-pk-truncated-1b-secp256k1';
      b.activeTampers = ['Truncated PK (2624 B)'];
      return b;
    },
  });

  push({
    id: 'neg-pk-trailing-1b-ed25519',
    title: 'Public key trailing 1 B (1985 B vs 1984 B)',
    category: 'Wire Length & Boundaries',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_PK_TRAILING_BYTES',
    summary: 'Extra trailing byte after PQ public key rejected without partial parsing.',
    buildBundle: () => {
      const b = makeValidBase('neg-pk-tr-ed', ED, 'pure');
      b.publicKey = concatBytes(b.publicKey, new Uint8Array([0x00]));
      b.vectorId = 'neg-pk-trailing-1b-ed25519';
      b.activeTampers = ['Trailing PK byte (1985 B)'];
      return b;
    },
  });

  push({
    id: 'neg-pk-trailing-1b-secp256k1',
    title: 'Public key trailing 1 B (2626 B vs 2625 B)',
    category: 'Wire Length & Boundaries',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_PK_TRAILING_BYTES',
    summary: 'Trailing garbage byte appended to 2625 B hybrid key rejected.',
    buildBundle: () => {
      const b = makeValidBase('neg-pk-tr-secp', SECP, 'prehash');
      b.publicKey = concatBytes(b.publicKey, new Uint8Array([0xaa]));
      b.vectorId = 'neg-pk-trailing-1b-secp256k1';
      b.activeTampers = ['Trailing PK byte (2626 B)'];
      return b;
    },
  });

  push({
    id: 'neg-pk-classical-only-ed25519',
    title: 'Classical-only Ed25519 public key (32 B, missing ML-DSA-65)',
    category: 'Wire Length & Boundaries',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_PK_TRUNCATED',
    summary: 'Downgrade attempt providing only 32 B classical key without 1952 B ML-DSA-65 key.',
    buildBundle: () => {
      const b = makeValidBase('neg-pk-conly-ed', ED, 'pure');
      b.publicKey = b.publicKey.subarray(0, 32);
      b.vectorId = 'neg-pk-classical-only-ed25519';
      b.activeTampers = ['Classical-only PK (32 B)'];
      return b;
    },
  });

  push({
    id: 'neg-pk-classical-only-secp256k1',
    title: 'Classical-only secp256k1 public key (33 B, missing ML-DSA-87)',
    category: 'Wire Length & Boundaries',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_PK_TRUNCATED',
    summary: 'Downgrade attempt providing only 33 B SEC1 key without 2592 B ML-DSA-87 key.',
    buildBundle: () => {
      const b = makeValidBase('neg-pk-conly-secp', SECP, 'pure');
      b.publicKey = b.publicKey.subarray(0, 33);
      b.vectorId = 'neg-pk-classical-only-secp256k1';
      b.activeTampers = ['Classical-only PK (33 B)'];
      return b;
    },
  });

  push({
    id: 'neg-pk-empty-0b',
    title: 'Empty public key buffer (0 B)',
    category: 'Wire Length & Boundaries',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_PK_TRUNCATED',
    summary: 'Zero-length public key rejected immediately at wire-length check.',
    buildBundle: () => {
      const b = makeValidBase('neg-pk-0', ED, 'prehash');
      b.publicKey = new Uint8Array(0);
      b.vectorId = 'neg-pk-empty-0b';
      b.activeTampers = ['Empty PK (0 B)'];
      return b;
    },
  });

  push({
    id: 'neg-sig-truncated-1b-ed25519',
    title: 'Signature truncated by 1 B (3372 B vs 3373 B)',
    category: 'Wire Length & Boundaries',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_SIG_TRUNCATED',
    summary: 'Missing final hint byte in ML-DSA-65 signature (3372 B != 3373 B).',
    buildBundle: () => {
      const b = makeValidBase('neg-sig-t-ed', ED, 'pure');
      b.signature = b.signature.subarray(0, 3372);
      b.vectorId = 'neg-sig-truncated-1b-ed25519';
      b.activeTampers = ['Truncated Signature (3372 B)'];
      return b;
    },
  });

  push({
    id: 'neg-sig-truncated-1b-secp256k1',
    title: 'Signature truncated by 1 B (4690 B vs 4691 B)',
    category: 'Wire Length & Boundaries',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_SIG_TRUNCATED',
    summary: 'Missing final byte in ML-DSA-87 signature (4690 B != 4691 B).',
    buildBundle: () => {
      const b = makeValidBase('neg-sig-t-secp', SECP, 'pure');
      b.signature = b.signature.subarray(0, 4690);
      b.vectorId = 'neg-sig-truncated-1b-secp256k1';
      b.activeTampers = ['Truncated Signature (4690 B)'];
      return b;
    },
  });

  push({
    id: 'neg-sig-trailing-1b-ed25519',
    title: 'Signature trailing 1 B (3374 B vs 3373 B)',
    category: 'Wire Length & Boundaries',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_SIG_TRAILING_BYTES',
    summary: 'Appended 0x00 byte violates strict fixed-length zero-prefix wire format.',
    buildBundle: () => {
      const b = makeValidBase('neg-sig-tr-ed', ED, 'prehash');
      b.signature = concatBytes(b.signature, new Uint8Array([0x00]));
      b.vectorId = 'neg-sig-trailing-1b-ed25519';
      b.activeTampers = ['Trailing Signature Byte (3374 B)'];
      return b;
    },
  });

  push({
    id: 'neg-sig-trailing-1b-secp256k1',
    title: 'Signature trailing 1 B (4692 B vs 4691 B)',
    category: 'Wire Length & Boundaries',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_SIG_TRAILING_BYTES',
    summary: 'Appended 0x01 trailing byte rejected prior to curve verification.',
    buildBundle: () => {
      const b = makeValidBase('neg-sig-tr-secp', SECP, 'prehash');
      b.signature = concatBytes(b.signature, new Uint8Array([0x01]));
      b.vectorId = 'neg-sig-trailing-1b-secp256k1';
      b.activeTampers = ['Trailing Signature Byte (4692 B)'];
      return b;
    },
  });

  push({
    id: 'neg-sig-classical-only-64b',
    title: 'Classical-only signature (64 B, PQ stripped)',
    category: 'Wire Length & Boundaries',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_SIG_TRUNCATED',
    summary: 'PQ-stripping attack sending only 64 B classical signature.',
    buildBundle: () => {
      const b = makeValidBase('neg-sig-conly', ED, 'pure');
      b.signature = b.signature.subarray(0, 64);
      b.vectorId = 'neg-sig-classical-only-64b';
      b.activeTampers = ['Classical-only signature (64 B)'];
      return b;
    },
  });

  push({
    id: 'neg-sig-pq-only-mldsa65',
    title: 'PQ-only ML-DSA-65 signature (3309 B, classical stripped)',
    category: 'Wire Length & Boundaries',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_SIG_TRUNCATED',
    summary: 'Classical-stripping attack sending only 3309 B ML-DSA-65 bytes.',
    buildBundle: () => {
      const b = makeValidBase('neg-sig-pq65', ED, 'pure');
      b.signature = b.signature.subarray(64);
      b.vectorId = 'neg-sig-pq-only-mldsa65';
      b.activeTampers = ['PQ-only signature (3309 B)'];
      return b;
    },
  });

  push({
    id: 'neg-sig-pq-only-mldsa87',
    title: 'PQ-only ML-DSA-87 signature (4627 B, classical stripped)',
    category: 'Wire Length & Boundaries',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_SIG_TRUNCATED',
    summary: 'Classical-stripping attack sending only 4627 B ML-DSA-87 bytes.',
    buildBundle: () => {
      const b = makeValidBase('neg-sig-pq87', SECP, 'prehash');
      b.signature = b.signature.subarray(64);
      b.vectorId = 'neg-sig-pq-only-mldsa87';
      b.activeTampers = ['PQ-only signature (4627 B)'];
      return b;
    },
  });

  // =========================================================================
  // 4. CLASSICAL CANONICALITY & CURVE NEGATIVE VECTORS (15 vectors)
  // =========================================================================
  for (const mode of ['pure', 'prehash'] as VerifyMode[]) {
    push({
      id: `neg-ed25519-flip-r-bit-${mode}`,
      title: `Ed25519 1-bit flip in R (${mode})`,
      category: 'Classical Canonicality & Curves',
      suiteId: ED,
      mode,
      expectedValid: false,
      expectedClassical: 'FAILED',
      expectedPq: 'PASSED',
      expectedStage: 'classical',
      expectedErrorCode: 'ERR_CLASSICAL_VERIFY_FAILED',
      summary: 'Single bit flipped at sig[0] (Ed25519 R). PQ half still passes, hybrid rejects.',
      buildBundle: () => {
        const b = makeValidBase(`neg-ed-r-${mode}`, ED, mode);
        b.signature[0] ^= 0x01;
        b.vectorId = `neg-ed25519-flip-r-bit-${mode}`;
        b.activeTampers = ['sig[0] ^= 0x01 (Ed25519 R)'];
        return b;
      },
    });

    push({
      id: `neg-ed25519-flip-s-bit-${mode}`,
      title: `Ed25519 1-bit flip in S (${mode})`,
      category: 'Classical Canonicality & Curves',
      suiteId: ED,
      mode,
      expectedValid: false,
      expectedClassical: 'FAILED',
      expectedPq: 'PASSED',
      expectedStage: 'classical',
      expectedErrorCode: 'ERR_CLASSICAL_VERIFY_FAILED',
      summary: 'Single bit flipped at sig[32] (Ed25519 S). PQ half passes, hybrid rejects.',
      buildBundle: () => {
        const b = makeValidBase(`neg-ed-s-${mode}`, ED, mode);
        b.signature[32] ^= 0x01;
        b.vectorId = `neg-ed25519-flip-s-bit-${mode}`;
        b.activeTampers = ['sig[32] ^= 0x01 (Ed25519 S)'];
        return b;
      },
    });
  }

  push({
    id: 'neg-ed25519-non-canonical-r-exact-p',
    title: 'Ed25519 non-canonical R (y = p = 2^255 − 19)',
    category: 'Classical Canonicality & Curves',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'PASSED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_ED25519_NON_CANONICAL_R',
    summary: 'R encodes y = 2^255 - 19 (ed ff ff ... 7f), rejected by strict RFC 8032 canonicality.',
    buildBundle: () => {
      const b = makeValidBase('neg-ed-ncr-p', ED, 'pure');
      b.signature.set(writeBigIntLE(ED25519_P, 32), 0);
      b.vectorId = 'neg-ed25519-non-canonical-r-exact-p';
      b.activeTampers = ['Non-canonical Ed25519 R (y = p)'];
      return b;
    },
  });

  push({
    id: 'neg-ed25519-non-canonical-r-max-y',
    title: 'Ed25519 non-canonical R (y = 2^255 − 1, prehash)',
    category: 'Classical Canonicality & Curves',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'PASSED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_ED25519_NON_CANONICAL_R',
    summary: 'R encodes y = 2^255 - 1 (ff ff ... 7f >= p) in prehash mode.',
    buildBundle: () => {
      const b = makeValidBase('neg-ed-ncr-max', ED, 'prehash');
      b.signature.set(writeBigIntLE((1n << 255n) - 1n, 32), 0);
      b.vectorId = 'neg-ed25519-non-canonical-r-max-y';
      b.activeTampers = ['Non-canonical Ed25519 R (y = 2^255 - 1)'];
      return b;
    },
  });

  push({
    id: 'neg-ed25519-non-canonical-s-plus-l',
    title: 'Ed25519 non-canonical S (S = L)',
    category: 'Classical Canonicality & Curves',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'PASSED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_ED25519_NON_CANONICAL_S',
    summary: 'S equals Ed25519 group order L; strict verifier requires 0 <= S < L.',
    buildBundle: () => {
      const b = makeValidBase('neg-ed-ncs-l', ED, 'pure');
      b.signature.set(writeBigIntLE(ED25519_L, 32), 32);
      b.vectorId = 'neg-ed25519-non-canonical-s-plus-l';
      b.activeTampers = ['Non-canonical Ed25519 S (S = L)'];
      return b;
    },
  });

  push({
    id: 'neg-ed25519-non-canonical-s-overflow',
    title: 'Ed25519 non-canonical S (S = L + 42, prehash)',
    category: 'Classical Canonicality & Curves',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'PASSED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_ED25519_NON_CANONICAL_S',
    summary: 'Malleable S + L scalar rejected immediately in Ed25519 canonical check.',
    buildBundle: () => {
      const b = makeValidBase('neg-ed-ncs-ov', ED, 'prehash');
      b.signature.set(writeBigIntLE(ED25519_L + 42n, 32), 32);
      b.vectorId = 'neg-ed25519-non-canonical-s-overflow';
      b.activeTampers = ['Non-canonical Ed25519 S (S = L + 42)'];
      return b;
    },
  });

  push({
    id: 'neg-ed25519-small-order-identity-pk',
    title: 'Ed25519 small-order public key (identity point)',
    category: 'Classical Canonicality & Curves',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'PASSED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_ED25519_SMALL_ORDER_KEY',
    summary: 'RFC 8032 identity point 01 00 ... 00 rejected to block small-subgroup attacks.',
    buildBundle: () => {
      const b = makeValidBase('neg-ed-so-id', ED, 'pure');
      b.publicKey.set(
        hexToBytes('0100000000000000000000000000000000000000000000000000000000000000'),
        0,
      );
      b.vectorId = 'neg-ed25519-small-order-identity-pk';
      b.activeTampers = ['Ed25519 identity small-order PK'];
      return b;
    },
  });

  push({
    id: 'neg-ed25519-small-order-torsion8-pk',
    title: 'Ed25519 small-order public key (order-8 torsion point)',
    category: 'Classical Canonicality & Curves',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'PASSED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_ED25519_SMALL_ORDER_KEY',
    summary: 'Order-8 torsion point c7 17 6a 70 ... rejected by strict key validation.',
    buildBundle: () => {
      const b = makeValidBase('neg-ed-so-8', ED, 'prehash');
      b.publicKey.set(
        hexToBytes('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a'),
        0,
      );
      b.vectorId = 'neg-ed25519-small-order-torsion8-pk';
      b.activeTampers = ['Ed25519 order-8 torsion PK'];
      return b;
    },
  });

  for (const mode of ['pure', 'prehash'] as VerifyMode[]) {
    push({
      id: `neg-secp256k1-high-s-${mode}`,
      title: `secp256k1 high-S malleability (s′ = n − s, ${mode})`,
      category: 'Classical Canonicality & Curves',
      suiteId: SECP,
      mode,
      expectedValid: false,
      expectedClassical: 'FAILED',
      expectedPq: 'PASSED',
      expectedStage: 'classical',
      expectedErrorCode: 'ERR_SECP256K1_HIGH_S',
      summary: 'Malleated signature with s = n - s_low (> n/2) rejected by strict low-S rule.',
      buildBundle: () => {
        const b = makeValidBase(`neg-secp-hs-${mode}`, SECP, mode);
        const sLow = readBigIntBE(b.signature.subarray(32, 64));
        const sHigh = SECP256K1_N - sLow;
        b.signature.set(writeBigIntBE(sHigh, 32), 32);
        b.vectorId = `neg-secp256k1-high-s-${mode}`;
        b.activeTampers = ['secp256k1 High-S (s > n/2)'];
        return b;
      },
    });
  }

  push({
    id: 'neg-secp256k1-invalid-prefix-0x04',
    title: 'secp256k1 invalid SEC1 prefix 0x04 (uncompressed marker)',
    category: 'Classical Canonicality & Curves',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'PASSED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_SECP256K1_INVALID_PUBKEY',
    summary: 'Compressed 33 B pubkey must start with 0x02 or 0x03; 0x04 is rejected.',
    buildBundle: () => {
      const b = makeValidBase('neg-secp-p04', SECP, 'pure');
      b.publicKey[0] = 0x04;
      b.vectorId = 'neg-secp256k1-invalid-prefix-0x04';
      b.activeTampers = ['Invalid SEC1 prefix 0x04'];
      return b;
    },
  });

  push({
    id: 'neg-secp256k1-invalid-prefix-0x00',
    title: 'secp256k1 invalid SEC1 prefix 0x00 (point at infinity)',
    category: 'Classical Canonicality & Curves',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'PASSED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_SECP256K1_INVALID_PUBKEY',
    summary: 'Point-at-infinity prefix 0x00 rejected in compressed SEC1 parser.',
    buildBundle: () => {
      const b = makeValidBase('neg-secp-p00', SECP, 'prehash');
      b.publicKey[0] = 0x00;
      b.vectorId = 'neg-secp256k1-invalid-prefix-0x00';
      b.activeTampers = ['Invalid SEC1 prefix 0x00'];
      return b;
    },
  });

  push({
    id: 'neg-secp256k1-zero-r-scalar',
    title: 'secp256k1 zero r scalar (r = 0)',
    category: 'Classical Canonicality & Curves',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'PASSED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_SECP256K1_ZERO_OR_OOB_SCALAR',
    summary: 'Zero r-component violates 0 < r < n ECDSA invariant.',
    buildBundle: () => {
      const b = makeValidBase('neg-secp-r0', SECP, 'pure');
      b.signature.fill(0, 0, 32);
      b.vectorId = 'neg-secp256k1-zero-r-scalar';
      b.activeTampers = ['secp256k1 r = 0'];
      return b;
    },
  });

  // =========================================================================
  // 5. POST-QUANTUM ML-DSA NEGATIVE VECTORS (12 vectors)
  // =========================================================================
  for (const mode of ['pure', 'prehash'] as VerifyMode[]) {
    push({
      id: `neg-mldsa65-flip-ctilde-${mode}`,
      title: `ML-DSA-65 1-bit flip in commitment hash c_tilde (${mode})`,
      category: 'Post-Quantum ML-DSA',
      suiteId: ED,
      mode,
      expectedValid: false,
      expectedClassical: 'PASSED',
      expectedPq: 'FAILED',
      expectedStage: 'pq_mldsa',
      expectedErrorCode: 'ERR_PQ_VERIFY_FAILED',
      summary: 'Classical Ed25519 passes, ML-DSA-65 rejects due to 1-bit flip at offset 64.',
      buildBundle: () => {
        const b = makeValidBase(`neg-pq65-c-${mode}`, ED, mode);
        b.signature[64] ^= 0x01;
        b.vectorId = `neg-mldsa65-flip-ctilde-${mode}`;
        b.activeTampers = ['sig[64] ^= 0x01 (ML-DSA-65 c_tilde)'];
        return b;
      },
    });

    push({
      id: `neg-mldsa65-flip-z-${mode}`,
      title: `ML-DSA-65 1-bit flip in response vector z (${mode})`,
      category: 'Post-Quantum ML-DSA',
      suiteId: ED,
      mode,
      expectedValid: false,
      expectedClassical: 'PASSED',
      expectedPq: 'FAILED',
      expectedStage: 'pq_mldsa',
      expectedErrorCode: 'ERR_PQ_VERIFY_FAILED',
      summary: '1-bit flip inside ML-DSA-65 z polynomial (offset 120) breaks Az - ct1 reconstruction.',
      buildBundle: () => {
        const b = makeValidBase(`neg-pq65-z-${mode}`, ED, mode);
        b.signature[120] ^= 0x80;
        b.vectorId = `neg-mldsa65-flip-z-${mode}`;
        b.activeTampers = ['sig[120] ^= 0x80 (ML-DSA-65 z)'];
        return b;
      },
    });
  }

  push({
    id: 'neg-mldsa65-invalid-hint-order',
    title: 'ML-DSA-65 non-canonical hint vector h (unsorted indices)',
    category: 'Post-Quantum ML-DSA',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_MLDSA_INVALID_HINT',
    summary: 'FIPS 204 HintBitUnpack requires strictly increasing hint indices per polynomial.',
    buildBundle: () => {
      const b = makeValidBase('neg-pq65-h1', ED, 'pure');
      b.signature[3370] = 0xff;
      b.pqFlavor = 'invalid-hint-encoding';
      b.vectorId = 'neg-mldsa65-invalid-hint-order';
      b.activeTampers = ['ML-DSA-65 invalid hint encoding'];
      return b;
    },
  });

  push({
    id: 'neg-mldsa65-invalid-hint-weight',
    title: 'ML-DSA-65 hint weight exceeds omega = 55',
    category: 'Post-Quantum ML-DSA',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_MLDSA_INVALID_HINT',
    summary: 'Excess hint count > 55 rejected by FIPS 204 ML-DSA-65 hint decoder.',
    buildBundle: () => {
      const b = makeValidBase('neg-pq65-h2', ED, 'prehash');
      b.signature[3372] = 0x7f;
      b.pqFlavor = 'invalid-hint-encoding';
      b.vectorId = 'neg-mldsa65-invalid-hint-weight';
      b.activeTampers = ['ML-DSA-65 hint weight > omega'];
      return b;
    },
  });

  for (const mode of ['pure', 'prehash'] as VerifyMode[]) {
    push({
      id: `neg-mldsa87-flip-ctilde-${mode}`,
      title: `ML-DSA-87 1-bit flip in commitment hash c_tilde (${mode})`,
      category: 'Post-Quantum ML-DSA',
      suiteId: SECP,
      mode,
      expectedValid: false,
      expectedClassical: 'PASSED',
      expectedPq: 'FAILED',
      expectedStage: 'pq_mldsa',
      expectedErrorCode: 'ERR_PQ_VERIFY_FAILED',
      summary: 'Classical secp256k1 passes, ML-DSA-87 fails at commitment offset 64.',
      buildBundle: () => {
        const b = makeValidBase(`neg-pq87-c-${mode}`, SECP, mode);
        b.signature[64] ^= 0x01;
        b.vectorId = `neg-mldsa87-flip-ctilde-${mode}`;
        b.activeTampers = ['sig[64] ^= 0x01 (ML-DSA-87 c_tilde)'];
        return b;
      },
    });

    push({
      id: `neg-mldsa87-flip-z-${mode}`,
      title: `ML-DSA-87 1-bit flip in response vector z (${mode})`,
      category: 'Post-Quantum ML-DSA',
      suiteId: SECP,
      mode,
      expectedValid: false,
      expectedClassical: 'PASSED',
      expectedPq: 'FAILED',
      expectedStage: 'pq_mldsa',
      expectedErrorCode: 'ERR_PQ_VERIFY_FAILED',
      summary: '1-bit flip in ML-DSA-87 z vector (offset 200) invalidates lattice equation.',
      buildBundle: () => {
        const b = makeValidBase(`neg-pq87-z-${mode}`, SECP, mode);
        b.signature[200] ^= 0x04;
        b.vectorId = `neg-mldsa87-flip-z-${mode}`;
        b.activeTampers = ['sig[200] ^= 0x04 (ML-DSA-87 z)'];
        return b;
      },
    });
  }

  push({
    id: 'neg-mldsa87-invalid-hint',
    title: 'ML-DSA-87 non-canonical hint vector h (weight > omega = 75)',
    category: 'Post-Quantum ML-DSA',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_MLDSA_INVALID_HINT',
    summary: 'Non-canonical hint tail rejected by FIPS 204 ML-DSA-87 verifier.',
    buildBundle: () => {
      const b = makeValidBase('neg-pq87-h', SECP, 'pure');
      b.signature[4690] = 0xfe;
      b.pqFlavor = 'invalid-hint-encoding';
      b.vectorId = 'neg-mldsa87-invalid-hint';
      b.activeTampers = ['ML-DSA-87 invalid hint vector'];
      return b;
    },
  });

  push({
    id: 'neg-mldsa87-mutated-pk-t1',
    title: 'ML-DSA-87 mutated public key t1 polynomial byte',
    category: 'Post-Quantum ML-DSA',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_MLDSA_INVALID_PUBKEY',
    summary: 'Corrupted byte in ML-DSA-87 t1 public key half (offset 65) fails PQ verification.',
    buildBundle: () => {
      const b = makeValidBase('neg-pq87-pk', SECP, 'prehash');
      b.publicKey[65] ^= 0x10;
      b.pqFlavor = 'malformed-t1-pk';
      b.vectorId = 'neg-mldsa87-mutated-pk-t1';
      b.activeTampers = ['pk[65] ^= 0x10 (ML-DSA-87 t1)'];
      return b;
    },
  });

  // =========================================================================
  // 6. MODE & HASHML-DSA INTEROP CONFUSION VECTORS (8 vectors)
  // =========================================================================
  push({
    id: 'prehash-pq-uses-pure-mldsa-ed25519',
    title: 'prehash-pq-uses-pure-mldsa (Ed25519+ML-DSA-65)',
    category: 'Mode & HashML-DSA Interop',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_PQ_PURE_MLDSA_IN_PREHASH',
    summary: "Mode is 0x01 (prehash), classical signed M', but PQ half used pure ML-DSA (0x00) instead of HashML-DSA (0x01).",
    buildBundle: () => {
      const b = makeValidBase('neg-inter-1', ED, 'prehash');
      b.pqFlavor = 'pure-mldsa-in-prehash';
      b.vectorId = 'prehash-pq-uses-pure-mldsa-ed25519';
      b.activeTampers = ['PQ used pure ML-DSA (0x00) in prehash mode'];
      return b;
    },
  });

  push({
    id: 'prehash-pq-uses-pure-mldsa-secp256k1',
    title: 'prehash-pq-uses-pure-mldsa (secp256k1+ML-DSA-87)',
    category: 'Mode & HashML-DSA Interop',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_PQ_PURE_MLDSA_IN_PREHASH',
    summary: 'Named interop vector: prehash mode requires FIPS 204 HashML-DSA, not pure ML-DSA.',
    buildBundle: () => {
      const b = makeValidBase('neg-inter-2', SECP, 'prehash');
      b.pqFlavor = 'pure-mldsa-in-prehash';
      b.vectorId = 'prehash-pq-uses-pure-mldsa-secp256k1';
      b.activeTampers = ['PQ used pure ML-DSA (0x00) in prehash mode'];
      return b;
    },
  });

  push({
    id: 'pure-pq-uses-hashmldsa-ed25519',
    title: 'pure-pq-uses-hashmldsa (Ed25519+ML-DSA-65)',
    category: 'Mode & HashML-DSA Interop',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_PQ_HASHMLDSA_IN_PURE',
    summary: 'Mode is 0x00 (pure), but PQ half mistakenly produced a HashML-DSA (0x01) signature.',
    buildBundle: () => {
      const b = makeValidBase('neg-inter-3', ED, 'pure');
      b.pqFlavor = 'hash-mldsa-in-pure';
      b.vectorId = 'pure-pq-uses-hashmldsa-ed25519';
      b.activeTampers = ['PQ used HashML-DSA (0x01) in pure mode'];
      return b;
    },
  });

  push({
    id: 'pure-pq-uses-hashmldsa-secp256k1',
    title: 'pure-pq-uses-hashmldsa (secp256k1+ML-DSA-87)',
    category: 'Mode & HashML-DSA Interop',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_PQ_HASHMLDSA_IN_PURE',
    summary: 'Named interop vector: pure mode forbids HashML-DSA domain byte 0x01.',
    buildBundle: () => {
      const b = makeValidBase('neg-inter-4', SECP, 'pure');
      b.pqFlavor = 'hash-mldsa-in-pure';
      b.vectorId = 'pure-pq-uses-hashmldsa-secp256k1';
      b.activeTampers = ['PQ used HashML-DSA (0x01) in pure mode'];
      return b;
    },
  });

  push({
    id: 'prehash-pq-hashes-raw-msg-ed25519',
    title: "Prehash double-hashing bug: SHA-512(msg) instead of SHA-512(M') (Ed25519)",
    category: 'Mode & HashML-DSA Interop',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_PQ_PREHASH_RAW_DIGEST',
    summary: "Classic interop trap: passing SHA-512(message) into HashML-DSA skips M' framing.",
    buildBundle: () => {
      const b = makeValidBase('neg-inter-5', ED, 'prehash');
      b.pqFlavor = 'prehash-raw-message-digest';
      b.vectorId = 'prehash-pq-hashes-raw-msg-ed25519';
      b.activeTampers = ["HashML-DSA signed SHA-512(msg) instead of SHA-512(M')"];
      return b;
    },
  });

  push({
    id: 'prehash-pq-hashes-raw-msg-secp256k1',
    title: "Prehash double-hashing bug: SHA-512(msg) instead of SHA-512(M') (secp256k1)",
    category: 'Mode & HashML-DSA Interop',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'PASSED',
    expectedPq: 'FAILED',
    expectedStage: 'pq_mldsa',
    expectedErrorCode: 'ERR_PQ_PREHASH_RAW_DIGEST',
    summary: "HashML-DSA-87 signed SHA-512(message) rather than SHA-512(M'), diverging at final 64 B of M''.",
    buildBundle: () => {
      const b = makeValidBase('neg-inter-6', SECP, 'prehash');
      b.pqFlavor = 'prehash-raw-message-digest';
      b.vectorId = 'prehash-pq-hashes-raw-msg-secp256k1';
      b.activeTampers = ["HashML-DSA signed SHA-512(msg) instead of SHA-512(M')"];
      return b;
    },
  });

  push({
    id: 'neg-mode-downgrade-prehash-as-pure',
    title: 'Mode confusion: prehash bundle verified under pure mode',
    category: 'Mode & HashML-DSA Interop',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'FAILED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_MODE_MISMATCH',
    summary: "Signed in prehash (0x01), verified in pure (0x00). Both halves fail because M' encodes mode byte.",
    buildBundle: () => {
      const b = makeValidBase('neg-inter-7', ED, 'prehash');
      b.mode = 'pure';
      b.vectorId = 'neg-mode-downgrade-prehash-as-pure';
      b.activeTampers = ['Signed prehash (0x01), verified pure (0x00)'];
      return b;
    },
  });

  push({
    id: 'neg-mode-upgrade-pure-as-prehash',
    title: 'Mode confusion: pure bundle verified under prehash mode',
    category: 'Mode & HashML-DSA Interop',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'FAILED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_MODE_MISMATCH',
    summary: "Signed in pure (0x00), verified in prehash (0x01). Both halves reject over divergent M'.",
    buildBundle: () => {
      const b = makeValidBase('neg-inter-8', SECP, 'pure');
      b.mode = 'prehash';
      b.vectorId = 'neg-mode-upgrade-pure-as-prehash';
      b.activeTampers = ['Signed pure (0x00), verified prehash (0x01)'];
      return b;
    },
  });

  // =========================================================================
  // 7. CONTEXT SWAP & SUBSTITUTION NEGATIVE VECTORS (8 vectors)
  // =========================================================================
  for (const sm of suiteModes) {
    push({
      id: `neg-context-swap-${sm.tag}-${sm.mode}`,
      title: `Context-swap mismatch ("ctx-a" -> "ctx-b") — ${sm.tag} ${sm.mode}`,
      category: 'Context Swap & Substitution',
      suiteId: sm.suite,
      mode: sm.mode,
      expectedValid: false,
      expectedClassical: 'FAILED',
      expectedPq: 'FAILED',
      expectedStage: 'classical',
      expectedErrorCode: 'ERR_CONTEXT_MISMATCH',
      summary: "Signed under context 'ctx-a' and verified under 'ctx-b'; domain binding rejects both halves.",
      buildBundle: () => {
        const b = makeValidBase(`neg-ctxswap-${sm.tag}-${sm.mode}`, sm.suite, sm.mode, 'ctx-a');
        b.context = utf8ToBytes('ctx-b');
        b.vectorId = `neg-context-swap-${sm.tag}-${sm.mode}`;
        b.activeTampers = ['Context swapped: "ctx-a" -> "ctx-b"'];
        return b;
      },
    });
  }

  push({
    id: 'neg-message-1bit-flip-ed25519',
    title: 'Message 1-bit mutation — Ed25519+ML-DSA-65 pure',
    category: 'Context Swap & Substitution',
    suiteId: ED,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'FAILED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_CLASSICAL_VERIFY_FAILED',
    summary: 'Single bit flipped in raw message body invalidates both Ed25519 and ML-DSA-65 halves.',
    buildBundle: () => {
      const b = makeValidBase('neg-msg-ed', ED, 'pure');
      b.message = new Uint8Array(b.message);
      b.message[0] ^= 0x01;
      b.vectorId = 'neg-message-1bit-flip-ed25519';
      b.activeTampers = ['Message byte 0 bit-flipped'];
      return b;
    },
  });

  push({
    id: 'neg-message-1bit-flip-secp256k1',
    title: 'Message 1-bit mutation — secp256k1+ML-DSA-87 prehash',
    category: 'Context Swap & Substitution',
    suiteId: SECP,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'FAILED',
    expectedPq: 'FAILED',
    expectedStage: 'classical',
    expectedErrorCode: 'ERR_CLASSICAL_VERIFY_FAILED',
    summary: "Single bit flipped in message alters SHA-512(message), M', and SHA-512(M'); both halves reject.",
    buildBundle: () => {
      const b = makeValidBase('neg-msg-secp', SECP, 'prehash');
      b.message = new Uint8Array(b.message);
      b.message[b.message.length - 1] ^= 0x01;
      b.vectorId = 'neg-message-1bit-flip-secp256k1';
      b.activeTampers = ['Message final byte bit-flipped'];
      return b;
    },
  });

  push({
    id: 'neg-cross-suite-ed-under-secp',
    title: 'Cross-suite substitution: Ed25519+ML-DSA-65 bundle verified as secp256k1+ML-DSA-87',
    category: 'Context Swap & Substitution',
    suiteId: SECP,
    mode: 'pure',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_PK_TRUNCATED',
    summary: 'Out-of-band suite mismatch catches 1984 B PK != 2625 B immediately at fixed-length parser.',
    buildBundle: () => {
      const b = makeValidBase('neg-xsuite-1', ED, 'pure');
      b.suiteId = SECP;
      b.vectorId = 'neg-cross-suite-ed-under-secp';
      b.activeTampers = ['Cross-suite: Ed25519 bundle verified under secp256k1'];
      return b;
    },
  });

  push({
    id: 'neg-cross-suite-secp-under-ed',
    title: 'Cross-suite substitution: secp256k1+ML-DSA-87 bundle verified as Ed25519+ML-DSA-65',
    category: 'Context Swap & Substitution',
    suiteId: ED,
    mode: 'prehash',
    expectedValid: false,
    expectedClassical: 'SKIPPED',
    expectedPq: 'SKIPPED',
    expectedStage: 'wire_length',
    expectedErrorCode: 'ERR_PK_TRAILING_BYTES',
    summary: 'Out-of-band suite mismatch rejects 2625 B PK against 1984 B expectation with trailing-bytes error.',
    buildBundle: () => {
      const b = makeValidBase('neg-xsuite-2', SECP, 'prehash');
      b.suiteId = ED;
      b.vectorId = 'neg-cross-suite-secp-under-ed';
      b.activeTampers = ['Cross-suite: secp256k1 bundle verified under Ed25519'];
      return b;
    },
  });

  return list;
}

export const TEST_VECTORS: TestVectorMeta[] = buildAllVectors();

export const VECTOR_STATS = {
  total: TEST_VECTORS.length, // 79
  valid: TEST_VECTORS.filter((v) => v.expectedValid).length, // 10
  negative: TEST_VECTORS.filter((v) => !v.expectedValid).length, // 69
};
