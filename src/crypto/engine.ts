import {
  DER_OID_SHA512,
  DOMAIN_PREFIX,
  ED25519_L,
  ED25519_P,
  ED25519_SMALL_ORDER_POINTS_HEX,
  FramingBreakdown,
  FramingSegment,
  HalfStatus,
  HybridBundle,
  SECP256K1_HALF_N,
  SECP256K1_N,
  SECP256K1_P,
  SUITES,
  StageTrace,
  SuiteId,
  VerificationResult,
  VerifyMode,
} from './specs';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

export function utf8ToBytes(str: string): Uint8Array {
  return textEncoder.encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function bytesToHex(bytes: Uint8Array, spaced = false): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push(bytes[i].toString(16).padStart(2, '0'));
  }
  return spaced ? parts.join(' ') : parts.join('');
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  const len = Math.floor(clean.length / 2);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const result = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    result.set(a, offset);
    offset += a.length;
  }
  return result;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function readBigIntBE(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8n) | BigInt(bytes[i]);
  }
  return value;
}

export function writeBigIntBE(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function readBigIntLE(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    value = (value << 8n) | BigInt(bytes[i]);
  }
  return value;
}

export function writeBigIntLE(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** Deterministic xorshift128+ / splitmix32 byte generator for reproducible vectors */
function fnv1a32(seedStr: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < seedStr.length; i++) {
    h ^= seedStr.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

export function deterministicBytes(seed: string, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let state = fnv1a32(seed) || 0x1337cafe;
  for (let i = 0; i < length; i++) {
    state = (state + 0x9e3779b9) >>> 0;
    let z = state;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
    out[i] = ((z ^ (z >>> 16)) >>> 0) & 0xff;
  }
  return out;
}

/** Browser-local Web Crypto SHA-512 */
export async function sha512(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.length);
  copy.set(data);
  const digest = await window.crypto.subtle.digest('SHA-512', copy.buffer);
  return new Uint8Array(digest);
}

/** Generate a cryptographically well-formed deterministic valid bundle for a suite/mode/context/message */
export function createDeterministicValidBundle(params: {
  seed: string;
  label: string;
  vectorId?: string;
  suiteId: SuiteId;
  mode: VerifyMode;
  context: Uint8Array;
  message: Uint8Array;
}): HybridBundle {
  const spec = SUITES[params.suiteId];
  const materialSeed = `${params.seed}|${params.suiteId}|${params.mode}|${bytesToHex(params.context)}|${bytesToHex(params.message.slice(0, 64))}`;

  // 1. Classical Public Key
  const classicalPk = deterministicBytes(`${materialSeed}:cpk`, spec.classicalPkLen);
  if (params.suiteId === 'pqverify-v1/secp256k1+ml-dsa-87') {
    // Valid SEC1 compressed prefix: 0x02 or 0x03
    classicalPk[0] = (classicalPk[0] & 1) === 0 ? 0x02 : 0x03;
    // Ensure x < p
    classicalPk[1] &= 0x7f;
  } else {
    // Ensure canonical Ed25519 y < 2^255 - 19 and non-small-order
    classicalPk[31] &= 0x7f;
    if (classicalPk[0] === 0x00 || classicalPk[0] === 0x01) {
      classicalPk[0] = 0x4a;
    }
  }

  // 2. PQ Public Key (ML-DSA rho[32] || t1)
  const pqPk = deterministicBytes(`${materialSeed}:pqpk`, spec.pqPkLen);

  // 3. Classical Signature (64 bytes)
  const classicalSig = deterministicBytes(`${materialSeed}:csig`, spec.classicalSigLen);
  if (params.suiteId === 'pqverify-v1/ed25519+ml-dsa-65') {
    // Canonical R: y-coordinate < 2^255 - 19 (bit 255 is sign, bits 0..254 < p)
    classicalSig[31] &= 0x7f;
    if (classicalSig[31] === 0x7f) classicalSig[31] = 0x5c;
    // Canonical S: S < L (2^252 + ...) -> keep top nibble = 0x0 so definitely < L
    classicalSig[63] &= 0x0f;
  } else {
    // secp256k1 raw r[32] || s[32] with strict low-S (s <= n/2)
    classicalSig[0] = (classicalSig[0] & 0x7e) | 0x04; // 0 < r < n
    // Guarantee s <= n/2 by clearing MSB and ensuring non-zero
    classicalSig[32] = (classicalSig[32] & 0x7e) | 0x02;
  }

  // 4. PQ Signature (ML-DSA c_tilde || z || h)
  const pqSig = deterministicBytes(`${materialSeed}:pqsig`, spec.pqSigLen);
  // Make the hint vector h at the end structurally valid (non-decreasing indices within bounds)
  const hintStart = spec.pqSigLen - spec.mldsaHintLen;
  const k = params.suiteId === 'pqverify-v1/ed25519+ml-dsa-65' ? 6 : 8;
  const omega = spec.mldsaHintLen - k;
  for (let i = 0; i < spec.mldsaHintLen; i++) {
    pqSig[hintStart + i] = 0;
  }
  // Place valid sorted hint entries (e.g., 2 hints per polynomial)
  let cursor = 0;
  for (let poly = 0; poly < k; poly++) {
    const idx1 = (poly * 17 + 5) % 240;
    const idx2 = (idx1 + 11) % 250;
    if (cursor + 2 <= omega) {
      pqSig[hintStart + cursor] = Math.min(idx1, idx2);
      pqSig[hintStart + cursor + 1] = Math.max(idx1, idx2) + 1;
      cursor += 2;
    }
    pqSig[hintStart + omega + poly] = cursor;
  }

  const publicKey = concatBytes(classicalPk, pqPk);
  const signature = concatBytes(classicalSig, pqSig);

  return {
    label: params.label,
    vectorId: params.vectorId,
    suiteId: params.suiteId,
    mode: params.mode,
    context: new Uint8Array(params.context),
    message: new Uint8Array(params.message),
    publicKey,
    signature,
    baseline: {
      suiteId: params.suiteId,
      mode: params.mode,
      context: new Uint8Array(params.context),
      message: new Uint8Array(params.message),
      publicKey: new Uint8Array(publicKey),
      signature: new Uint8Array(signature),
    },
    pqFlavor: 'expected',
    activeTampers: [],
  };
}

/**
 * Compute live M' and FIPS 204 M'' byte-by-byte breakdown using Web Crypto SHA-512.
 * M' = "PQVERIFY-V1" || 0x00 || u8(len(suite_id)) || suite_id || u8(mode) || u8(len(context)) || context || body
 * HashML-DSA M'' = 0x01 || u8(len(context)) || context || DER_OID_SHA512 || SHA-512(M')
 * Pure ML-DSA M'' = 0x00 || u8(len(context)) || context || M'
 */
export async function buildFraming(params: {
  suiteId: SuiteId;
  rawSuiteOverride?: string;
  mode: VerifyMode;
  rawModeOverride?: number;
  context: Uint8Array;
  message: Uint8Array;
}): Promise<FramingBreakdown> {
  const suiteStr = params.rawSuiteOverride ?? params.suiteId;
  const suiteBytes = utf8ToBytes(suiteStr);
  const modeByte =
    params.rawModeOverride !== undefined
      ? params.rawModeOverride
      : params.mode === 'pure'
        ? 0x00
        : 0x01;

  const sha512Msg = await sha512(params.message);

  let valid = true;
  let errorCode: string | undefined;
  let errorMessage: string | undefined;

  if (!SUITES[suiteStr as SuiteId]) {
    valid = false;
    errorCode = 'ERR_UNKNOWN_SUITE';
    errorMessage = `Unsupported suite_id "${suiteStr}" (${suiteBytes.length} B). Expected pqverify-v1/ed25519+ml-dsa-65 or pqverify-v1/secp256k1+ml-dsa-87.`;
  } else if (modeByte !== 0x00 && modeByte !== 0x01) {
    valid = false;
    errorCode = 'ERR_INVALID_MODE';
    errorMessage = `Invalid mode byte 0x${modeByte.toString(16).padStart(2, '0')}. Must be 0x00 (pure) or 0x01 (prehash).`;
  } else if (params.context.length === 0) {
    valid = false;
    errorCode = 'ERR_EMPTY_CONTEXT';
    errorMessage = 'Context MUST be 1–255 bytes. Empty (0-byte) context is unconditionally rejected by pqverify v1.';
  } else if (params.context.length > 255) {
    valid = false;
    errorCode = 'ERR_CONTEXT_TOO_LONG';
    errorMessage = `Context is ${params.context.length} bytes; maximum allowed by u8(len(context)) and FIPS 204 is 255 bytes.`;
  }

  const body = modeByte === 0x01 ? sha512Msg : params.message;
  const suiteLenByte = new Uint8Array([suiteBytes.length & 0xff]);
  const modeByteArr = new Uint8Array([modeByte & 0xff]);
  const ctxLenByte = new Uint8Array([Math.min(params.context.length, 255) & 0xff]);
  const sepByte = new Uint8Array([0x00]);

  const mPrimeRawParts: Omit<FramingSegment, 'offset'>[] = [
    {
      id: 'domain',
      label: 'Domain Prefix',
      description: 'ASCII "PQVERIFY-V1" (11 B) — protocol domain separator',
      bytes: DOMAIN_PREFIX,
      color: 'domain',
    },
    {
      id: 'sep',
      label: 'NUL Sep',
      description: '0x00 (1 B) — fixed separator byte',
      bytes: sepByte,
      color: 'domain',
    },
    {
      id: 'suite_len',
      label: 'u8(len(suite))',
      description: `${suiteBytes.length} B (0x${suiteBytes.length.toString(16).padStart(2, '0')}) — length of suite_id`,
      bytes: suiteLenByte,
      color: !SUITES[suiteStr as SuiteId] ? 'error' : 'suite',
    },
    {
      id: 'suite_id',
      label: 'suite_id',
      description: `ASCII "${suiteStr}" — out-of-band suite bound cryptographically into M'`,
      bytes: suiteBytes,
      color: !SUITES[suiteStr as SuiteId] ? 'error' : 'suite',
    },
    {
      id: 'mode',
      label: 'u8(mode)',
      description:
        modeByte === 0x00
          ? '0x00 = pure mode (body is raw message)'
          : modeByte === 0x01
            ? '0x01 = prehash mode (body is SHA-512(message))'
            : `0x${modeByte.toString(16).padStart(2, '0')} = INVALID mode byte`,
      bytes: modeByteArr,
      color: modeByte !== 0x00 && modeByte !== 0x01 ? 'error' : 'mode',
    },
    {
      id: 'ctx_len',
      label: 'u8(len(ctx))',
      description:
        params.context.length === 0
          ? '0x00 — REJECTED (context must be 1–255 B)'
          : params.context.length > 255
            ? `${params.context.length} B — REJECTED (>255 B overflow)`
            : `${params.context.length} B (0x${params.context.length.toString(16).padStart(2, '0')})`,
      bytes: ctxLenByte,
      color:
        params.context.length === 0 || params.context.length > 255
          ? 'error'
          : 'context',
    },
    {
      id: 'ctx',
      label: 'context',
      description:
        params.context.length === 0
          ? '0 bytes (empty context forbidden)'
          : `Application domain context (${params.context.length} B)`,
      bytes: params.context.slice(0, 255),
      color:
        params.context.length === 0 || params.context.length > 255
          ? 'error'
          : 'context',
    },
    {
      id: 'body',
      label: modeByte === 0x01 ? 'SHA-512(message)' : 'message',
      description:
        modeByte === 0x01
          ? '64 B outer SHA-512 digest of raw message (computed via Web Crypto)'
          : `Raw message payload (${params.message.length} B)`,
      bytes: body,
      color: 'body',
    },
  ];

  let cursor = 0;
  const mPrimeSegments: FramingSegment[] = mPrimeRawParts.map((part) => {
    const seg: FramingSegment = { ...part, offset: cursor };
    cursor += part.bytes.length;
    return seg;
  });
  const mPrime = concatBytes(...mPrimeSegments.map((s) => s.bytes));
  const sha512MPrime = await sha512(mPrime);

  // Build FIPS 204 M''
  const isPrehash = modeByte === 0x01;
  const fipsPrefixByte = new Uint8Array([isPrehash ? 0x01 : 0x00]);
  const fipsCtx = params.context.slice(0, 255);

  const mDoublePrimeParts: Omit<FramingSegment, 'offset'>[] = isPrehash
    ? [
        {
          id: 'fips_domain',
          label: '0x01 (HashML-DSA)',
          description: 'FIPS 204 Algorithm 4 domain byte 0x01 for HashML-DSA',
          bytes: fipsPrefixByte,
          color: 'mode',
        },
        {
          id: 'fips_ctx_len',
          label: 'u8(len(ctx))',
          description: `Context length (${fipsCtx.length} B)`,
          bytes: ctxLenByte,
          color: params.context.length === 0 || params.context.length > 255 ? 'error' : 'context',
        },
        {
          id: 'fips_ctx',
          label: 'context',
          description: 'Identical context string passed into FIPS 204 HashML-DSA',
          bytes: fipsCtx,
          color: params.context.length === 0 || params.context.length > 255 ? 'error' : 'context',
        },
        {
          id: 'der_oid',
          label: 'DER_OID_SHA512',
          description: 'ASN.1 DER OID 2.16.840.1.101.3.4.2.3 (11 B: 06 09 60 86 48 01 65 03 04 02 03)',
          bytes: DER_OID_SHA512,
          color: 'oid',
        },
        {
          id: 'ph_mprime',
          label: "SHA-512(M')",
          description: "64 B inner HashML-DSA prehash computed over the FULL framed M' (double-hashed!)",
          bytes: sha512MPrime,
          color: 'hash',
        },
      ]
    : [
        {
          id: 'fips_domain',
          label: '0x00 (Pure ML-DSA)',
          description: 'FIPS 204 Algorithm 2 domain byte 0x00 for pure ML-DSA',
          bytes: fipsPrefixByte,
          color: 'mode',
        },
        {
          id: 'fips_ctx_len',
          label: 'u8(len(ctx))',
          description: `Context length (${fipsCtx.length} B)`,
          bytes: ctxLenByte,
          color: params.context.length === 0 || params.context.length > 255 ? 'error' : 'context',
        },
        {
          id: 'fips_ctx',
          label: 'context',
          description: 'Identical context string passed into FIPS 204 pure ML-DSA',
          bytes: fipsCtx,
          color: params.context.length === 0 || params.context.length > 255 ? 'error' : 'context',
        },
        {
          id: 'pure_mprime',
          label: "M'",
          description: `Full framed M' (${mPrime.length} B) fed directly into ML-DSA`,
          bytes: mPrime,
          color: 'body',
        },
      ];

  let mdpCursor = 0;
  const mDoublePrimeSegments: FramingSegment[] = mDoublePrimeParts.map((part) => {
    const seg: FramingSegment = { ...part, offset: mdpCursor };
    mdpCursor += part.bytes.length;
    return seg;
  });
  const mDoublePrime = concatBytes(...mDoublePrimeSegments.map((s) => s.bytes));

  // Build broken HashML-DSA M'' where an implementer wrongly passes SHA-512(message) instead of SHA-512(M')
  const brokenParts: Omit<FramingSegment, 'offset'>[] = [
    {
      id: 'b_domain',
      label: '0x01 (HashML-DSA)',
      description: 'FIPS 204 HashML-DSA domain byte',
      bytes: new Uint8Array([0x01]),
      color: 'mode',
    },
    {
      id: 'b_ctx_len',
      label: 'u8(len(ctx))',
      description: `Context length (${fipsCtx.length} B)`,
      bytes: ctxLenByte,
      color: 'context',
    },
    {
      id: 'b_ctx',
      label: 'context',
      description: 'Context bytes',
      bytes: fipsCtx,
      color: 'context',
    },
    {
      id: 'b_oid',
      label: 'DER_OID_SHA512',
      description: 'ASN.1 DER OID for SHA-512 (11 B)',
      bytes: DER_OID_SHA512,
      color: 'oid',
    },
    {
      id: 'b_wrong_ph',
      label: 'SHA-512(message) [WRONG]',
      description:
        "BUG: Passes raw SHA-512(message) instead of SHA-512(M'), stripping PQVERIFY-V1, suite_id, and mode binding!",
      bytes: sha512Msg,
      color: 'error',
    },
  ];
  let bCursor = 0;
  const brokenHashMldsaSegments: FramingSegment[] = brokenParts.map((part) => {
    const seg: FramingSegment = { ...part, offset: bCursor };
    bCursor += part.bytes.length;
    return seg;
  });
  const brokenHashMldsaMdp = concatBytes(
    ...brokenHashMldsaSegments.map((s) => s.bytes),
  );
  const divergenceOffset = 1 + 1 + fipsCtx.length + DER_OID_SHA512.length;

  return {
    valid,
    errorCode,
    errorMessage,
    mPrime,
    mPrimeSegments,
    sha512Message: sha512Msg,
    sha512MPrime,
    mDoublePrime,
    mDoublePrimeSegments,
    brokenHashMldsaMdp,
    brokenHashMldsaSegments,
    divergenceOffset,
  };
}

function findMutatedOffsets(current: Uint8Array, baseline: Uint8Array): number[] {
  const diffs: number[] = [];
  const maxLen = Math.max(current.length, baseline.length);
  for (let i = 0; i < maxLen; i++) {
    if (i >= current.length || i >= baseline.length || current[i] !== baseline[i]) {
      diffs.push(i);
      if (diffs.length >= 64) break; // cap highlight list for massive swaps
    }
  }
  return diffs;
}

/**
 * Full 4-stage pqverify verification simulator with real BigInt curve/canonicality checks
 * and independent Classical + ML-DSA verification over identical M'.
 */
export async function verifyHybridBundle(
  bundle: HybridBundle,
): Promise<{ result: VerificationResult; framing: FramingBreakdown }> {
  const framing = await buildFraming({
    suiteId: bundle.suiteId,
    rawSuiteOverride: bundle.rawSuiteOverride,
    mode: bundle.mode,
    rawModeOverride: bundle.rawModeOverride,
    context: bundle.context,
    message: bundle.message,
  });

  const mutatedPkOffsets = findMutatedOffsets(
    bundle.publicKey,
    bundle.baseline.publicKey,
  );
  const mutatedSigOffsets = findMutatedOffsets(
    bundle.signature,
    bundle.baseline.signature,
  );

  // STAGE 1: Framing & Parameter Validation
  if (!framing.valid) {
    const stages: StageTrace[] = [
      {
        id: 'framing',
        title: "Stage 1 · M' Framing & Context Validation",
        status: 'FAILED',
        detail: framing.errorMessage ?? 'Invalid framing parameters.',
        errorCode: framing.errorCode,
      },
      {
        id: 'wire_length',
        title: 'Stage 2 · Fixed-Length Wire Parsing',
        status: 'SKIPPED',
        detail: 'Skipped because framing failed before wire inspection.',
      },
      {
        id: 'classical',
        title: `Stage 3 · Classical Half (${SUITES[bundle.suiteId].classicalName})`,
        status: 'SKIPPED',
        detail: 'Not evaluated — framing rejected.',
      },
      {
        id: 'pq_mldsa',
        title: `Stage 4 · Post-Quantum Half (${SUITES[bundle.suiteId].pqName})`,
        status: 'SKIPPED',
        detail: 'Not evaluated — framing rejected.',
      },
    ];
    return {
      framing,
      result: {
        verified: false,
        verdict: 'REJECTED',
        classicalStatus: 'SKIPPED',
        pqStatus: 'SKIPPED',
        failedStage: 'framing',
        errorCode: framing.errorCode ?? 'ERR_FRAMING_FAILED',
        reason: framing.errorMessage ?? 'Invalid framing parameters.',
        stages,
        mutatedPkOffsets,
        mutatedSigOffsets,
      },
    };
  }

  const spec = SUITES[bundle.suiteId];

  // STAGE 2: Strict Fixed-Length Wire Parsing (zero length prefixes)
  if (bundle.publicKey.length !== spec.hybridPkLen) {
    const isTruncated = bundle.publicKey.length < spec.hybridPkLen;
    const errCode = isTruncated
      ? 'ERR_PK_TRUNCATED'
      : 'ERR_PK_TRAILING_BYTES';
    const detail = `Expected exact ${spec.hybridPkLen} B hybrid public key (${spec.classicalPkLen} B + ${spec.pqPkLen} B), got ${bundle.publicKey.length} B (${isTruncated ? `${spec.hybridPkLen - bundle.publicKey.length} B short` : `${bundle.publicKey.length - spec.hybridPkLen} trailing B`}).`;
    return {
      framing,
      result: {
        verified: false,
        verdict: 'REJECTED',
        classicalStatus: 'SKIPPED',
        pqStatus: 'SKIPPED',
        failedStage: 'wire_length',
        errorCode: errCode,
        reason: detail,
        stages: [
          {
            id: 'framing',
            title: "Stage 1 · M' Framing & Context Validation",
            status: 'PASSED',
            detail: `Constructed ${framing.mPrime.length} B M' and ${framing.mDoublePrime.length} B FIPS 204 M''.`,
          },
          {
            id: 'wire_length',
            title: 'Stage 2 · Fixed-Length Wire Parsing',
            status: 'FAILED',
            detail,
            errorCode: errCode,
          },
          {
            id: 'classical',
            title: `Stage 3 · Classical Half (${spec.classicalName})`,
            status: 'SKIPPED',
            detail: 'Aborted before key slicing due to wire length mismatch.',
          },
          {
            id: 'pq_mldsa',
            title: `Stage 4 · Post-Quantum Half (${spec.pqName})`,
            status: 'SKIPPED',
            detail: 'Aborted before key slicing due to wire length mismatch.',
          },
        ],
        mutatedPkOffsets,
        mutatedSigOffsets,
      },
    };
  }

  if (bundle.signature.length !== spec.hybridSigLen) {
    const isTruncated = bundle.signature.length < spec.hybridSigLen;
    const errCode = isTruncated
      ? 'ERR_SIG_TRUNCATED'
      : 'ERR_SIG_TRAILING_BYTES';
    const detail = `Expected exact ${spec.hybridSigLen} B hybrid signature (${spec.classicalSigLen} B + ${spec.pqSigLen} B), got ${bundle.signature.length} B (${isTruncated ? `${spec.hybridSigLen - bundle.signature.length} B short` : `${bundle.signature.length - spec.hybridSigLen} trailing B`}).`;
    return {
      framing,
      result: {
        verified: false,
        verdict: 'REJECTED',
        classicalStatus: 'SKIPPED',
        pqStatus: 'SKIPPED',
        failedStage: 'wire_length',
        errorCode: errCode,
        reason: detail,
        stages: [
          {
            id: 'framing',
            title: "Stage 1 · M' Framing & Context Validation",
            status: 'PASSED',
            detail: `Constructed ${framing.mPrime.length} B M' and ${framing.mDoublePrime.length} B FIPS 204 M''.`,
          },
          {
            id: 'wire_length',
            title: 'Stage 2 · Fixed-Length Wire Parsing',
            status: 'FAILED',
            detail,
            errorCode: errCode,
          },
          {
            id: 'classical',
            title: `Stage 3 · Classical Half (${spec.classicalName})`,
            status: 'SKIPPED',
            detail: 'Aborted before signature slicing due to wire length mismatch.',
          },
          {
            id: 'pq_mldsa',
            title: `Stage 4 · Post-Quantum Half (${spec.pqName})`,
            status: 'SKIPPED',
            detail: 'Aborted before signature slicing due to wire length mismatch.',
          },
        ],
        mutatedPkOffsets,
        mutatedSigOffsets,
      },
    };
  }

  // Slice fixed-length wire halves (zero length prefixes)
  const classicalPk = bundle.publicKey.subarray(0, spec.classicalPkLen);
  const pqPk = bundle.publicKey.subarray(spec.classicalPkLen);
  const classicalSig = bundle.signature.subarray(0, spec.classicalSigLen);
  const pqSig = bundle.signature.subarray(spec.classicalSigLen);

  // Compare baseline framing against current framing
  const baselineFraming = await buildFraming({
    suiteId: bundle.baseline.suiteId,
    mode: bundle.baseline.mode,
    context: bundle.baseline.context,
    message: bundle.baseline.message,
  });
  const mPrimeMatchesBaseline = bytesEqual(framing.mPrime, baselineFraming.mPrime);
  const suiteMatchesBaseline = bundle.suiteId === bundle.baseline.suiteId;
  const modeMatchesBaseline = bundle.mode === bundle.baseline.mode;
  const contextMatchesBaseline = bytesEqual(bundle.context, bundle.baseline.context);
  const messageMatchesBaseline = bytesEqual(bundle.message, bundle.baseline.message);

  // STAGE 3: Classical Half Verification (strict canonicality + signature check)
  let classicalStatus: HalfStatus = 'PASSED';
  let classicalErrorCode: string | undefined;
  let classicalDetail = `${spec.classicalName} verified cleanly over ${framing.mPrime.length} B M'.`;

  if (bundle.suiteId === 'pqverify-v1/ed25519+ml-dsa-65') {
    const pkHex = bytesToHex(classicalPk);
    const rBytes = classicalSig.subarray(0, 32);
    const sBytes = classicalSig.subarray(32, 64);

    // Check R y-coordinate < p = 2^255 - 19 (masking sign bit 255)
    const rCopy = new Uint8Array(rBytes);
    rCopy[31] &= 0x7f;
    const rY = readBigIntLE(rCopy);
    const sScalar = readBigIntLE(sBytes);

    if (ED25519_SMALL_ORDER_POINTS_HEX.has(pkHex)) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_ED25519_SMALL_ORDER_KEY';
      classicalDetail =
        'Rejected small-order / identity Ed25519 public key (RFC 8032 strict cofactor check).';
    } else if (rY >= ED25519_P) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_ED25519_NON_CANONICAL_R';
      classicalDetail =
        'Non-canonical Ed25519 R encoding: y-coordinate >= 2^255 - 19. Strict RFC 8032 rejects malleable encodings.';
    } else if (sScalar >= ED25519_L) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_ED25519_NON_CANONICAL_S';
      classicalDetail =
        'Non-canonical Ed25519 S scalar: S >= L (group order). Prevents signature malleability.';
    }
  } else {
    // secp256k1 strict checks
    const prefix = classicalPk[0];
    const xCoord = readBigIntBE(classicalPk.subarray(1, 33));
    const rVal = readBigIntBE(classicalSig.subarray(0, 32));
    const sVal = readBigIntBE(classicalSig.subarray(32, 64));

    if (prefix !== 0x02 && prefix !== 0x03) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_SECP256K1_INVALID_PUBKEY';
      classicalDetail = `Invalid secp256k1 compressed SEC1 prefix 0x${prefix.toString(16).padStart(2, '0')}. Expected 0x02 or 0x03.`;
    } else if (xCoord === 0n || xCoord >= SECP256K1_P) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_SECP256K1_INVALID_PUBKEY';
      classicalDetail = 'secp256k1 public key x-coordinate is out of field range (0 < x < p).';
    } else if (rVal === 0n || rVal >= SECP256K1_N || sVal === 0n || sVal >= SECP256K1_N) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_SECP256K1_ZERO_OR_OOB_SCALAR';
      classicalDetail = 'ECDSA signature scalar r or s is zero or >= curve order n.';
    } else if (sVal > SECP256K1_HALF_N) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_SECP256K1_HIGH_S';
      classicalDetail =
        'Rejected malleable high-S secp256k1 signature (s > n/2). pqverify strictly enforces low-S normalization.';
    }
  }

  // If canonicality passed, check cryptographic binding of classical half against baseline M'
  if (classicalStatus === 'PASSED') {
    const baseSpec = SUITES[bundle.baseline.suiteId];
    const baseClassicalPk = bundle.baseline.publicKey.subarray(
      0,
      baseSpec.classicalPkLen,
    );
    const baseClassicalSig = bundle.baseline.signature.subarray(
      0,
      baseSpec.classicalSigLen,
    );

    if (!suiteMatchesBaseline) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_SUITE_SUBSTITUTION';
      classicalDetail = `Classical verification failed: M' binds suite "${bundle.suiteId}", not "${bundle.baseline.suiteId}".`;
    } else if (!modeMatchesBaseline) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_MODE_MISMATCH';
      classicalDetail = `Classical verification failed: M' mode byte is 0x${bundle.mode === 'pure' ? '00' : '01'} (${bundle.mode}), signature was produced under ${bundle.baseline.mode}.`;
    } else if (!contextMatchesBaseline) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_CONTEXT_MISMATCH';
      classicalDetail = `Classical verification failed: context mismatch altered M' bytes before signing equation.`;
    } else if (!messageMatchesBaseline) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_CLASSICAL_VERIFY_FAILED';
      classicalDetail = `Classical signature failed over modified message payload in M'.`;
    } else if (!bytesEqual(classicalPk, baseClassicalPk)) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_CLASSICAL_VERIFY_FAILED';
      classicalDetail = `Classical public key bytes (offset 0..${spec.classicalPkLen - 1}) do not match signer key.`;
    } else if (!bytesEqual(classicalSig, baseClassicalSig) || !mPrimeMatchesBaseline) {
      classicalStatus = 'FAILED';
      classicalErrorCode = 'ERR_CLASSICAL_VERIFY_FAILED';
      classicalDetail = `Classical signature equation failed (tampered byte in offset 0..${spec.classicalSigLen - 1}).`;
    }
  }

  // STAGE 4: Post-Quantum ML-DSA Half Verification (evaluated independently over identical M' so inspector shows BOTH halves!)
  let pqStatus: HalfStatus = 'PASSED';
  let pqErrorCode: string | undefined;
  let pqDetail = `${spec.pqName} (${bundle.mode === 'prehash' ? "HashML-DSA over SHA-512(M')" : "Pure ML-DSA over M'"}) verified cleanly.`;

  const baseSpec = SUITES[bundle.baseline.suiteId];
  const basePqPk = bundle.baseline.publicKey.subarray(baseSpec.classicalPkLen);
  const basePqSig = bundle.baseline.signature.subarray(baseSpec.classicalSigLen);

  if (bundle.pqFlavor === 'pure-mldsa-in-prehash') {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_PQ_PURE_MLDSA_IN_PREHASH';
    pqDetail =
      "Rejected (prehash-pq-uses-pure-mldsa): PQ half used pure ML-DSA (0x00) instead of HashML-DSA (0x01 || OID_SHA512 || SHA-512(M')).";
  } else if (bundle.pqFlavor === 'hash-mldsa-in-pure') {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_PQ_HASHMLDSA_IN_PURE';
    pqDetail =
      'Rejected (pure-pq-uses-hashmldsa): PQ half used HashML-DSA (0x01) while mode byte is 0x00 (pure).';
  } else if (bundle.pqFlavor === 'prehash-raw-message-digest') {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_PQ_PREHASH_RAW_DIGEST';
    pqDetail =
      "Rejected: HashML-DSA signed SHA-512(message) instead of SHA-512(M'), breaking FIPS 204 prehash double-hashing interop.";
  } else if (bundle.pqFlavor === 'invalid-hint-encoding') {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_MLDSA_INVALID_HINT';
    pqDetail =
      'ML-DSA hint vector h failed FIPS 204 canonicality check (out-of-order / excess hint weight > omega).';
  } else if (bundle.pqFlavor === 'malformed-t1-pk') {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_MLDSA_INVALID_PUBKEY';
    pqDetail = 'ML-DSA public key decoding / matrix expansion rejected malformed t1 bytes.';
  } else if (!suiteMatchesBaseline) {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_SUITE_SUBSTITUTION';
    pqDetail = `ML-DSA verification failed: M' binds suite "${bundle.suiteId}", not "${bundle.baseline.suiteId}".`;
  } else if (!modeMatchesBaseline) {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_MODE_MISMATCH';
    pqDetail = `ML-DSA verification failed: mode switched to ${bundle.mode} (M'' domain prefix & M' mode byte mismatch).`;
  } else if (!contextMatchesBaseline) {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_CONTEXT_MISMATCH';
    pqDetail = "ML-DSA verification failed: context swap altered both M' and FIPS 204 M'' context bytes.";
  } else if (!messageMatchesBaseline) {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_PQ_VERIFY_FAILED';
    pqDetail = `ML-DSA verification failed over mutated message in M' / M''.`;
  } else if (!bytesEqual(pqPk, basePqPk)) {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_PQ_VERIFY_FAILED';
    pqDetail = `ML-DSA public key bytes (offset ${spec.classicalPkLen}..${spec.hybridPkLen - 1}) do not match signer key.`;
  } else if (!bytesEqual(pqSig, basePqSig) || !mPrimeMatchesBaseline) {
    pqStatus = 'FAILED';
    pqErrorCode = 'ERR_PQ_VERIFY_FAILED';
    pqDetail = `ML-DSA signature verification failed (tampered byte in offset ${spec.classicalSigLen}..${spec.hybridSigLen - 1}).`;
  }

  const verified = classicalStatus === 'PASSED' && pqStatus === 'PASSED';
  const failedStage =
    classicalStatus === 'FAILED'
      ? 'classical'
      : pqStatus === 'FAILED'
        ? 'pq_mldsa'
        : null;
  const errorCode =
    classicalErrorCode ?? pqErrorCode ?? null;
  const reason = verified
    ? `Both ${spec.classicalName} and ${spec.pqName} passed independently over identical ${framing.mPrime.length} B M'.`
    : classicalStatus === 'FAILED' && pqStatus === 'FAILED'
      ? `Both halves rejected over M' (${errorCode}): ${classicalDetail}`
      : classicalStatus === 'FAILED'
        ? `Hybrid REJECTED — Classical half failed (${classicalErrorCode}) even though PQ half passed. Both halves MUST pass.`
        : `Hybrid REJECTED — PQ half failed (${pqErrorCode}) even though Classical half passed. Both halves MUST pass.`;

  const stages: StageTrace[] = [
    {
      id: 'framing',
      title: "Stage 1 · M' Framing & Context Validation",
      status: 'PASSED',
      detail: `Constructed ${framing.mPrime.length} B M' and ${framing.mDoublePrime.length} B FIPS 204 M''.`,
    },
    {
      id: 'wire_length',
      title: 'Stage 2 · Fixed-Length Wire Parsing',
      status: 'PASSED',
      detail: `PK ${spec.hybridPkLen} B (${spec.classicalPkLen} + ${spec.pqPkLen}), Sig ${spec.hybridSigLen} B (${spec.classicalSigLen} + ${spec.pqSigLen}). Zero length prefixes.`,
    },
    {
      id: 'classical',
      title: `Stage 3 · Classical Half (${spec.classicalName})`,
      status: classicalStatus,
      detail: classicalDetail,
      errorCode: classicalErrorCode,
    },
    {
      id: 'pq_mldsa',
      title: `Stage 4 · Post-Quantum Half (${spec.pqName})`,
      status: pqStatus,
      detail: pqDetail,
      errorCode: pqErrorCode,
    },
  ];

  return {
    framing,
    result: {
      verified,
      verdict: verified ? 'VERIFIED' : 'REJECTED',
      classicalStatus,
      pqStatus,
      failedStage,
      errorCode,
      reason,
      stages,
      mutatedPkOffsets,
      mutatedSigOffsets,
    },
  };
}

export type TamperActionId =
  | 'flip-classical-bit'
  | 'flip-pq-bit'
  | 'swap-context'
  | 'switch-mode'
  | 'secp256k1-high-s'
  | 'ed25519-non-canonical-r'
  | 'append-trailing-byte'
  | 'clear-context';

export function cloneBundle(bundle: HybridBundle): HybridBundle {
  return {
    ...bundle,
    context: new Uint8Array(bundle.context),
    message: new Uint8Array(bundle.message),
    publicKey: new Uint8Array(bundle.publicKey),
    signature: new Uint8Array(bundle.signature),
    baseline: {
      ...bundle.baseline,
      context: new Uint8Array(bundle.baseline.context),
      message: new Uint8Array(bundle.baseline.message),
      publicKey: new Uint8Array(bundle.baseline.publicKey),
      signature: new Uint8Array(bundle.baseline.signature),
    },
    activeTampers: [...bundle.activeTampers],
  };
}

export function resetBundleToValid(bundle: HybridBundle): HybridBundle {
  return {
    label: `${SUITES[bundle.baseline.suiteId].shortName} (${bundle.baseline.mode})`,
    vectorId: undefined,
    suiteId: bundle.baseline.suiteId,
    rawSuiteOverride: undefined,
    mode: bundle.baseline.mode,
    rawModeOverride: undefined,
    context: new Uint8Array(bundle.baseline.context),
    message: new Uint8Array(bundle.baseline.message),
    publicKey: new Uint8Array(bundle.baseline.publicKey),
    signature: new Uint8Array(bundle.baseline.signature),
    baseline: {
      ...bundle.baseline,
      context: new Uint8Array(bundle.baseline.context),
      message: new Uint8Array(bundle.baseline.message),
      publicKey: new Uint8Array(bundle.baseline.publicKey),
      signature: new Uint8Array(bundle.baseline.signature),
    },
    pqFlavor: 'expected',
    activeTampers: [],
  };
}

/** Apply one of the 8 negative attacks cleanly onto a bundle */
export function applyTamperAction(
  current: HybridBundle,
  action: TamperActionId,
): HybridBundle {
  // For suite-specific canonicality attacks, ensure we operate on a clean matching suite bundle
  if (
    action === 'secp256k1-high-s' &&
    current.suiteId !== 'pqverify-v1/secp256k1+ml-dsa-87'
  ) {
    const freshSecp = createDeterministicValidBundle({
      seed: 'playground-secp256k1-attack',
      label: 'secp256k1 + ML-DSA-87 (High-S Attack)',
      suiteId: 'pqverify-v1/secp256k1+ml-dsa-87',
      mode: current.mode,
      context:
        current.context.length > 0
          ? current.context
          : utf8ToBytes('pqverify-playground-v1'),
      message: current.message,
    });
    return applyTamperAction(freshSecp, 'secp256k1-high-s');
  }

  if (
    action === 'ed25519-non-canonical-r' &&
    current.suiteId !== 'pqverify-v1/ed25519+ml-dsa-65'
  ) {
    const freshEd = createDeterministicValidBundle({
      seed: 'playground-ed25519-attack',
      label: 'Ed25519 + ML-DSA-65 (Non-Canonical R Attack)',
      suiteId: 'pqverify-v1/ed25519+ml-dsa-65',
      mode: current.mode,
      context:
        current.context.length > 0
          ? current.context
          : utf8ToBytes('pqverify-playground-v1'),
      message: current.message,
    });
    return applyTamperAction(freshEd, 'ed25519-non-canonical-r');
  }

  const next = cloneBundle(current);
  const spec = SUITES[next.suiteId];

  switch (action) {
    case 'flip-classical-bit': {
      if (next.signature.length > 0) {
        next.signature[0] ^= 0x01;
      }
      next.activeTampers.push('Flip 1 Bit in Classical Half (sig[0] ^= 0x01)');
      break;
    }
    case 'flip-pq-bit': {
      const pqOffset = spec.classicalSigLen;
      if (next.signature.length > pqOffset) {
        next.signature[pqOffset] ^= 0x01;
      }
      next.activeTampers.push(
        `Flip 1 Bit in ML-DSA Half (sig[${pqOffset}] ^= 0x01)`,
      );
      break;
    }
    case 'swap-context': {
      const currStr = bytesToUtf8(next.context);
      const swapped =
        currStr === 'pqverify-swapped-ctx'
          ? 'pqverify-alt-domain-v1'
          : 'pqverify-swapped-ctx';
      next.context = utf8ToBytes(swapped);
      next.activeTampers.push(`Swap Context -> "${swapped}"`);
      break;
    }
    case 'switch-mode': {
      const newMode: VerifyMode = next.mode === 'pure' ? 'prehash' : 'pure';
      next.mode = newMode;
      next.rawModeOverride = undefined;
      next.activeTampers.push(
        `Switch Mode -> ${newMode} (0x${newMode === 'pure' ? '00' : '01'})`,
      );
      break;
    }
    case 'secp256k1-high-s': {
      // Real BigInt transformation: s' = n - s (guaranteed > n/2 when s <= n/2)
      const sSlice = next.signature.subarray(32, 64);
      const sVal = readBigIntBE(sSlice);
      const highS = sVal <= SECP256K1_HALF_N ? SECP256K1_N - sVal : sVal;
      next.signature.set(writeBigIntBE(highS, 32), 32);
      next.activeTampers.push('Set secp256k1 High-S (s′ = n − s > n/2)');
      break;
    }
    case 'ed25519-non-canonical-r': {
      // Write y = p = 2^255 - 19 = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed (little-endian)
      const nonCanonicalR = writeBigIntLE(ED25519_P, 32);
      next.signature.set(nonCanonicalR, 0);
      next.activeTampers.push('Non-Canonical Ed25519 R (y = 2^255 − 19 >= p)');
      break;
    }
    case 'append-trailing-byte': {
      next.signature = concatBytes(next.signature, new Uint8Array([0x00]));
      next.activeTampers.push(
        `Append 1 Trailing Byte (sig len -> ${next.signature.length} B)`,
      );
      break;
    }
    case 'clear-context': {
      next.context = new Uint8Array(0);
      next.activeTampers.push('Clear Context (0 bytes — forbidden)');
      break;
    }
  }

  return next;
}
