import React from 'react';
import {
  RotateCcw,
  CheckCircle2,
  XCircle,
  MinusCircle,
  Zap,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react';
import {
  HalfStatus,
  HybridBundle,
  SUITES,
  VerificationResult,
} from '../crypto/specs';
import { TamperActionId } from '../crypto/engine';

interface AttackSimulatorProps {
  bundle: HybridBundle;
  verification: VerificationResult;
  onApplyTamper: (action: TamperActionId) => void;
  onResetValid: () => void;
}

interface AttackButtonSpec {
  id: TamperActionId;
  label: string;
  target: string;
  expectedError: string;
}

const ATTACK_ACTIONS: AttackButtonSpec[] = [
  {
    id: 'flip-classical-bit',
    label: 'Flip 1 Bit in Classical Half',
    target: 'sig[0] ^= 0x01 · PQ still passes',
    expectedError: 'ERR_CLASSICAL_VERIFY_FAILED',
  },
  {
    id: 'flip-pq-bit',
    label: 'Flip 1 Bit in ML-DSA Half',
    target: 'sig[64] ^= 0x01 · Classical still passes',
    expectedError: 'ERR_PQ_VERIFY_FAILED',
  },
  {
    id: 'swap-context',
    label: 'Swap Context String',
    target: "Alters M' & M'' · Both halves fail",
    expectedError: 'ERR_CONTEXT_MISMATCH',
  },
  {
    id: 'switch-mode',
    label: 'Switch Mode Pure↔Prehash',
    target: "Toggles u8(mode) 0x00↔0x01 in M'",
    expectedError: 'ERR_MODE_MISMATCH',
  },
  {
    id: 'secp256k1-high-s',
    label: 'Set secp256k1 High-S',
    target: 'BigInt s′ = n − s (> n/2)',
    expectedError: 'ERR_SECP256K1_HIGH_S',
  },
  {
    id: 'ed25519-non-canonical-r',
    label: 'Non-Canonical Ed25519 R',
    target: 'Writes y = 2^255 − 19 (>= p)',
    expectedError: 'ERR_ED25519_NON_CANONICAL_R',
  },
  {
    id: 'append-trailing-byte',
    label: 'Append 1 Trailing Byte',
    target: 'Appends 0x00 to signature wire bytes',
    expectedError: 'ERR_SIG_TRAILING_BYTES',
  },
  {
    id: 'clear-context',
    label: 'Clear Context (0 bytes)',
    target: 'Sets len(context) = 0 (forbidden)',
    expectedError: 'ERR_EMPTY_CONTEXT',
  },
];

function StatusTag({ status }: { status: HalfStatus }) {
  if (status === 'PASSED') {
    return (
      <span className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5" />
        PASSED
      </span>
    );
  }
  if (status === 'FAILED') {
    return (
      <span className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-rose-400 whitespace-nowrap">
        <XCircle className="w-3.5 h-3.5" />
        FAILED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 font-mono text-xs text-slate-400 whitespace-nowrap">
      <MinusCircle className="w-3.5 h-3.5" />
      SKIPPED
    </span>
  );
}

export const AttackSimulator: React.FC<AttackSimulatorProps> = ({
  bundle,
  verification,
  onApplyTamper,
  onResetValid,
}) => {
  const spec = SUITES[bundle.suiteId];

  return (
    <div className="space-y-4">
      {/* Live Dual-Half AND Combinator Verdict Card */}
      <section
        className={`rounded-lg border p-5 transition-colors ${
          verification.verified
            ? 'bg-emerald-950/20 border-emerald-500/40'
            : 'bg-rose-950/20 border-rose-500/45'
        }`}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            {verification.verified ? (
              <ShieldCheck className="w-6 h-6 text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <ShieldAlert className="w-6 h-6 text-rose-400 shrink-0 mt-0.5" />
            )}
            <div>
              <div className="flex items-center gap-2.5 flex-wrap">
                <span
                  className={`font-mono text-sm font-bold tracking-wide ${
                    verification.verified ? 'text-emerald-300' : 'text-rose-300'
                  }`}
                >
                  {verification.verdict}
                </span>
                {verification.errorCode && (
                  <>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="font-mono text-xs font-semibold text-rose-300">
                      {verification.errorCode}
                    </span>
                  </>
                )}
              </div>
              <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                {verification.reason}
              </p>
            </div>
          </div>
        </div>

        {/* Independent Classical AND PQ Half Readout */}
        <div className="mt-4 pt-3.5 border-t border-slate-800/80 grid grid-cols-2 gap-3">
          <div className="bg-slate-950/80 border border-slate-800 rounded px-3 py-2.5">
            <div className="text-[11px] text-cyan-300 font-medium">
              Classical Half ({spec.classicalName})
            </div>
            <div className="mt-1">
              <StatusTag status={verification.classicalStatus} />
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded px-3 py-2.5">
            <div className="text-[11px] text-indigo-300 font-medium">
              PQ Half ({spec.pqName})
            </div>
            <div className="mt-1">
              <StatusTag status={verification.pqStatus} />
            </div>
          </div>
        </div>

        <p className="text-[11px] text-slate-400 mt-2.5">
          Hybrid rule: <span className="font-mono text-slate-200">Classical(M′) AND ML-DSA(M″)</span> — passing only one half never validates the bundle.
        </p>

        {/* 4-Stage Pipeline Trace */}
        <div className="mt-4 pt-3.5 border-t border-slate-800/80 space-y-2">
          {verification.stages.map((st) => (
            <div
              key={st.id}
              className="flex items-start justify-between gap-3 text-xs py-1"
            >
              <div className="min-w-0">
                <div className="font-medium text-slate-200">{st.title}</div>
                <div className="text-[11px] text-slate-400 mt-0.5 leading-snug">
                  {st.detail}
                </div>
              </div>
              <div className="shrink-0 pt-0.5">
                <StatusTag status={st.status} />
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* 1-Click Negative Attack Simulator */}
      <section className="bg-slate-900/75 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              1-Click Negative Attack Simulator
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Mutate the active bundle and observe immediate rejection
            </p>
          </div>
          <button
            type="button"
            onClick={onResetValid}
            className="px-3 py-1.5 text-xs font-medium text-emerald-300 hover:text-emerald-200 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/35 rounded inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset Valid
          </button>
        </div>

        <div className="p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2 gap-2">
          {ATTACK_ACTIONS.map((atk) => (
            <button
              key={atk.id}
              type="button"
              onClick={() => onApplyTamper(atk.id)}
              className="text-left px-3 py-2.5 rounded border border-slate-800 bg-slate-950/90 hover:bg-rose-500/10 hover:border-rose-500/45 transition-colors group cursor-pointer"
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="text-xs font-medium text-slate-100 group-hover:text-rose-200 truncate">
                  {atk.label}
                </span>
                <Zap className="w-3.5 h-3.5 text-slate-500 group-hover:text-rose-400 shrink-0" />
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5 truncate">
                {atk.target}
              </div>
              <div className="font-mono text-[10px] text-rose-400/85 mt-1 truncate">
                {atk.expectedError}
              </div>
            </button>
          ))}
        </div>

        {/* Active Tampers Log */}
        {bundle.activeTampers.length > 0 && (
          <div className="px-4 py-3 border-t border-slate-800 bg-slate-950/60">
            <div className="text-[11px] font-medium text-slate-400 mb-1">
              Active Mutations ({bundle.activeTampers.length})
            </div>
            <ul className="space-y-1">
              {bundle.activeTampers.map((t, i) => (
                <li
                  key={`${t}-${i}`}
                  className="font-mono text-[11px] text-rose-300 truncate"
                >
                  {i + 1}. {t}
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>
    </div>
  );
};
