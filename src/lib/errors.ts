import { ERRORS, type ErrorCode } from '../pqverify/verify';

export type StageId = 'inputs' | 'lengths' | 'encoding' | 'components';

export interface StageInfo {
  id: StageId;
  step: number;
  title: string;
  detail: string;
}

/** The verification order from the pqverify-v1 spec, grouped into four stages. */
export const STAGES: readonly StageInfo[] = [
  { id: 'inputs', step: 1, title: 'Suite, mode, context, input types', detail: 'Suite id, then mode, then context (1..255 bytes), then message, key and signature must be byte arrays.' },
  { id: 'lengths', step: 2, title: 'Exact hybrid lengths', detail: 'Total key and signature length must match the suite. No length prefixes, no trailing bytes.' },
  { id: 'encoding', step: 3, title: 'Strict classical encoding', detail: "Classical key and signature are checked before any equation: canonical points, no small order, S < L, low-S." },
  { id: 'components', step: 4, title: "Build M', verify both halves", detail: "Both halves are always evaluated over the same M'. Valid only if both verify." },
];

export interface ErrorInfo {
  code: ErrorCode;
  stage: StageId;
  meaning: string;
}

/** The 12 error codes, worded as in the pqverify README. */
export const ERROR_INFO: Readonly<Record<ErrorCode, ErrorInfo>> = {
  [ERRORS.SUITE]: { code: ERRORS.SUITE, stage: 'inputs', meaning: 'Unknown suite id.' },
  [ERRORS.MODE]: { code: ERRORS.MODE, stage: 'inputs', meaning: 'Mode is not "pure" or "prehash".' },
  [ERRORS.CONTEXT]: { code: ERRORS.CONTEXT, stage: 'inputs', meaning: 'Context missing, empty, or longer than 255 bytes.' },
  [ERRORS.INPUT_TYPE]: { code: ERRORS.INPUT_TYPE, stage: 'inputs', meaning: 'Context, message, key or signature is present but not a Uint8Array.' },
  [ERRORS.PUBKEY_LENGTH]: { code: ERRORS.PUBKEY_LENGTH, stage: 'lengths', meaning: 'Hybrid public key has the wrong length.' },
  [ERRORS.SIG_LENGTH]: { code: ERRORS.SIG_LENGTH, stage: 'lengths', meaning: 'Hybrid signature has the wrong length.' },
  [ERRORS.CLASSICAL_PUBKEY]: { code: ERRORS.CLASSICAL_PUBKEY, stage: 'encoding', meaning: 'Classical key is non-canonical, off-curve or small-order.' },
  [ERRORS.CLASSICAL_SIG_ENCODING]: {
    code: ERRORS.CLASSICAL_SIG_ENCODING,
    stage: 'encoding',
    meaning: 'Classical signature is non-canonical or malleable (Ed25519: bad or small-order R, S >= L; secp256k1: r/s out of range, high-S).',
  },
  [ERRORS.CLASSICAL_INVALID]: { code: ERRORS.CLASSICAL_INVALID, stage: 'components', meaning: 'PQ half verified, classical half did not.' },
  [ERRORS.PQ_INVALID]: { code: ERRORS.PQ_INVALID, stage: 'components', meaning: 'Classical half verified, PQ half did not.' },
  [ERRORS.BOTH_INVALID]: { code: ERRORS.BOTH_INVALID, stage: 'components', meaning: 'Neither half verified.' },
  [ERRORS.INTERNAL]: { code: ERRORS.INTERNAL, stage: 'components', meaning: 'A backend or the verifier threw; treated as invalid.' },
};

export type StageStatus = 'pass' | 'fail' | 'not-reached';

/** Reconstruct which stage passed, failed, or was never reached from a verifier result. */
export function traceStages(error: ErrorCode | null): Record<StageId, StageStatus> {
  const out = {} as Record<StageId, StageStatus>;
  let failedAt: StageId | null = null;
  if (error !== null) {
    if (!Object.prototype.hasOwnProperty.call(ERROR_INFO, error)) {
      failedAt = 'inputs';
    } else {
      failedAt = ERROR_INFO[error].stage;
    }
  }
  let reached = true;
  for (const s of STAGES) {
    if (!reached) out[s.id] = 'not-reached';
    else if (s.id === failedAt) {
      out[s.id] = 'fail';
      reached = false;
    } else out[s.id] = 'pass';
  }
  return out;
}
