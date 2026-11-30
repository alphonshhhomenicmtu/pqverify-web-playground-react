import React, { useEffect, useMemo, useState } from 'react';
import { Copy, Check, Crosshair, ChevronLeft, ChevronRight } from 'lucide-react';
import { HybridBundle, SUITES, VerificationResult } from '../crypto/specs';
import { bytesToHex } from '../crypto/engine';

interface WireInspectorProps {
  bundle: HybridBundle;
  verification: VerificationResult;
  onFlipByte?: (target: 'pk' | 'sig', offset: number) => void;
}

type BufferKind = 'signature' | 'publicKey';

const BYTES_PER_ROW = 16;
const ROWS_PER_PAGE = 12; // 192 bytes per window
const PAGE_BYTES = BYTES_PER_ROW * ROWS_PER_PAGE;

function describeOffset(
  kind: BufferKind,
  offset: number,
  bundle: HybridBundle,
): { segment: string; tone: 'classical' | 'pq' | 'trailing' } {
  const spec = SUITES[bundle.suiteId];
  if (kind === 'publicKey') {
    if (offset >= spec.hybridPkLen) {
      return { segment: 'Trailing extra byte (out of spec)', tone: 'trailing' };
    }
    if (offset < spec.classicalPkLen) {
      if (bundle.suiteId === 'pqverify-v1/secp256k1+ml-dsa-87') {
        return {
          segment:
            offset === 0
              ? 'secp256k1 SEC1 compressed prefix (0x02/0x03)'
              : 'secp256k1 X-coordinate (classical_pk)',
          tone: 'classical',
        };
      }
      return { segment: 'Ed25519 compressed point (classical_pk)', tone: 'classical' };
    }
    const pqOff = offset - spec.classicalPkLen;
    return {
      segment:
        pqOff < 32
          ? `${spec.pqName} seed ρ (pq_pk[0..31])`
          : `${spec.pqName} packed t₁ polynomial (pq_pk)`,
      tone: 'pq',
    };
  }

  // Signature offsets
  if (offset >= spec.hybridSigLen) {
    return { segment: 'Trailing extra byte (out of spec)', tone: 'trailing' };
  }
  if (offset < spec.classicalSigLen) {
    if (bundle.suiteId === 'pqverify-v1/ed25519+ml-dsa-65') {
      return {
        segment:
          offset < 32
            ? 'Ed25519 R point (classical_sig[0..31])'
            : 'Ed25519 S scalar (classical_sig[32..63])',
        tone: 'classical',
      };
    }
    return {
      segment:
        offset < 32
          ? 'secp256k1 r scalar (classical_sig[0..31])'
          : 'secp256k1 low-S scalar (classical_sig[32..63])',
      tone: 'classical',
    };
  }

  const pqOff = offset - spec.classicalSigLen;
  if (pqOff < spec.mldsaCTildeLen) {
    return {
      segment: `${spec.pqName} commitment c̃ (pq_sig[0..${spec.mldsaCTildeLen - 1}])`,
      tone: 'pq',
    };
  }
  if (pqOff < spec.mldsaCTildeLen + spec.mldsaZLen) {
    return {
      segment: `${spec.pqName} response vector z (pq_sig)`,
      tone: 'pq',
    };
  }
  return {
    segment: `${spec.pqName} hint vector h (pq_sig tail)`,
    tone: 'pq',
  };
}

export const WireInspector: React.FC<WireInspectorProps> = ({
  bundle,
  verification,
  onFlipByte,
}) => {
  const [activeBuffer, setActiveBuffer] = useState<BufferKind>('signature');
  const [windowStart, setWindowStart] = useState<number>(0);
  const [hoveredOffset, setHoveredOffset] = useState<number | null>(null);
  const [copied, setCopied] = useState(false);

  const spec = SUITES[bundle.suiteId];
  const bytes = activeBuffer === 'signature' ? bundle.signature : bundle.publicKey;
  const expectedTotal =
    activeBuffer === 'signature' ? spec.hybridSigLen : spec.hybridPkLen;
  const boundaryOffset =
    activeBuffer === 'signature' ? spec.classicalSigLen : spec.classicalPkLen;
  const mutatedList =
    activeBuffer === 'signature'
      ? verification.mutatedSigOffsets
      : verification.mutatedPkOffsets;
  const mutatedSet = useMemo(() => new Set(mutatedList), [mutatedList]);

  // Auto-jump to first mutated byte when a tamper/vector changes
  useEffect(() => {
    if (mutatedList.length > 0) {
      const target = Math.floor(mutatedList[0] / PAGE_BYTES) * PAGE_BYTES;
      setWindowStart(Math.max(0, Math.min(target, Math.max(0, bytes.length - 1))));
    } else {
      setWindowStart(0);
    }
  }, [bundle.vectorId, bundle.activeTampers.length, activeBuffer, bytes.length]);

  const maxStart = Math.max(
    0,
    Math.floor(Math.max(0, bytes.length - 1) / PAGE_BYTES) * PAGE_BYTES,
  );
  const clampedStart = Math.min(windowStart, maxStart);
  const windowEnd = Math.min(bytes.length, clampedStart + PAGE_BYTES);

  const rows = useMemo(() => {
    const out: Array<{ rowOffset: number; slice: Uint8Array }> = [];
    for (let off = clampedStart; off < windowEnd; off += BYTES_PER_ROW) {
      out.push({
        rowOffset: off,
        slice: bytes.subarray(off, Math.min(windowEnd, off + BYTES_PER_ROW)),
      });
    }
    return out;
  }, [bytes, clampedStart, windowEnd]);

  const handleCopyHex = () => {
    navigator.clipboard?.writeText(bytesToHex(bytes)).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    });
  };

  const jumpTo = (offset: number) => {
    const aligned = Math.floor(Math.max(0, offset) / PAGE_BYTES) * PAGE_BYTES;
    setWindowStart(Math.min(aligned, maxStart));
  };

  const lengthDelta = bytes.length - expectedTotal;
  const hoveredInfo =
    hoveredOffset !== null && hoveredOffset < bytes.length
      ? {
          offset: hoveredOffset,
          value: bytes[hoveredOffset],
          ...describeOffset(activeBuffer, hoveredOffset, bundle),
          mutated: mutatedSet.has(hoveredOffset),
        }
      : null;

  // Compute readable non-collapsed proportions for the dual-half bar (min 14% visual width for classical so it stays legible)
  const classicalPct = Math.max(
    14,
    Math.min(28, (boundaryOffset / Math.max(1, expectedTotal)) * 100 * 6),
  );

  return (
    <section className="bg-slate-900/75 border border-slate-800 rounded-lg overflow-hidden">
      {/* Header row */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Suite & Wire Format Inspector
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 tabular-nums">
            Fixed-length concatenation · Zero length prefixes · Out-of-band suite binding (
            <span className="font-mono text-slate-300">{bundle.rawSuiteOverride ?? bundle.suiteId}</span>)
          </p>
        </div>

        {/* Buffer switcher */}
        <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-md">
          <button
            type="button"
            onClick={() => setActiveBuffer('signature')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeBuffer === 'signature'
                ? 'bg-slate-800 text-slate-100'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Hybrid Signature ({bundle.signature.length.toLocaleString()} B)
          </button>
          <button
            type="button"
            onClick={() => setActiveBuffer('publicKey')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeBuffer === 'publicKey'
                ? 'bg-slate-800 text-slate-100'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Hybrid Public Key ({bundle.publicKey.length.toLocaleString()} B)
          </button>
        </div>
      </div>

      {/* Dual-half fixed-length bar visualization */}
      <div className="px-5 py-4 border-b border-slate-800/80 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="font-mono text-slate-300">
            {activeBuffer === 'signature'
              ? 'hybrid_signature = classical_sig || pq_sig'
              : 'hybrid_public_key = classical_pk || pq_pk'}
          </div>
          <div className="flex items-center gap-3 tabular-nums">
            <span className="text-slate-400">
              Expected: <span className="text-slate-200 font-mono">{expectedTotal.toLocaleString()} B</span>
            </span>
            <span className="text-slate-600" aria-hidden="true">/</span>
            <span
              className={
                lengthDelta === 0
                  ? 'text-emerald-400 font-mono'
                  : 'text-rose-400 font-mono font-semibold'
              }
            >
              Actual: {bytes.length.toLocaleString()} B
              {lengthDelta !== 0
                ? ` (${lengthDelta > 0 ? `+${lengthDelta}` : lengthDelta} B)`
                : ' (EXACT)'}
            </span>
          </div>
        </div>

        {/* Byte slice bar */}
        <div className="flex h-10 w-full rounded overflow-hidden border border-slate-800 bg-slate-950">
          <button
            type="button"
            onClick={() => jumpTo(0)}
            style={{ width: `${classicalPct}%` }}
            className="h-full bg-cyan-500/15 hover:bg-cyan-500/25 border-r border-cyan-500/40 px-2.5 flex flex-col justify-center text-left transition-colors cursor-pointer min-w-0"
            title="Jump to classical half (offset 0x0000)"
          >
            <span className="text-[11px] font-semibold text-cyan-300 truncate">
              {spec.classicalName}
            </span>
            <span className="text-[10px] font-mono text-cyan-200/75 tabular-nums truncate">
              0..{Math.min(boundaryOffset - 1, Math.max(0, bytes.length - 1))} ({boundaryOffset} B)
            </span>
          </button>

          <button
            type="button"
            onClick={() => jumpTo(boundaryOffset)}
            className="flex-1 h-full bg-indigo-500/15 hover:bg-indigo-500/25 px-3 flex flex-col justify-center text-left transition-colors cursor-pointer min-w-0"
            title={`Jump to post-quantum half (offset ${boundaryOffset})`}
          >
            <span className="text-[11px] font-semibold text-indigo-300 truncate">
              {spec.pqName} ({activeBuffer === 'signature' ? 'pq_sig: c̃ || z || h' : 'pq_pk: ρ || t₁'})
            </span>
            <span className="text-[10px] font-mono text-indigo-200/75 tabular-nums truncate">
              {boundaryOffset}..{expectedTotal - 1} (
              {(expectedTotal - boundaryOffset).toLocaleString()} B)
            </span>
          </button>

          {lengthDelta > 0 && (
            <button
              type="button"
              onClick={() => jumpTo(expectedTotal)}
              className="w-24 h-full bg-rose-500/25 hover:bg-rose-500/35 border-l border-rose-500/50 px-2 flex flex-col justify-center text-left cursor-pointer shrink-0"
              title="Jump to illegal trailing bytes"
            >
              <span className="text-[11px] font-semibold text-rose-300 truncate">
                Trailing
              </span>
              <span className="text-[10px] font-mono text-rose-200 tabular-nums">
                +{lengthDelta} B
              </span>
            </button>
          )}
        </div>

        {/* Quick Jump & Actions bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => jumpTo(0)}
              className="px-2.5 py-1 text-xs font-mono bg-slate-950 hover:bg-slate-800 text-cyan-300 border border-slate-800 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              0x0000 Classical
            </button>
            <button
              type="button"
              onClick={() => jumpTo(boundaryOffset)}
              className="px-2.5 py-1 text-xs font-mono bg-slate-950 hover:bg-slate-800 text-indigo-300 border border-slate-800 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              0x{boundaryOffset.toString(16).padStart(4, '0')} PQ Boundary
            </button>
            <button
              type="button"
              onClick={() => jumpTo(Math.max(0, bytes.length - 1))}
              className="px-2.5 py-1 text-xs font-mono bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Tail Bytes
            </button>
            {mutatedList.length > 0 && (
              <button
                type="button"
                onClick={() => jumpTo(mutatedList[0])}
                className="px-2.5 py-1 text-xs font-mono bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/40 rounded transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Crosshair className="w-3.5 h-3.5" />
                Mutated @ 0x{mutatedList[0].toString(16).padStart(4, '0')}
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopyHex}
              className="px-2.5 py-1 text-xs text-slate-300 hover:text-slate-100 bg-slate-950 hover:bg-slate-800 border border-slate-800 rounded inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  Copied Hex
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Copy Full Hex
                </>
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Hex / ASCII Grid */}
      <div className="bg-slate-950/90 px-4 py-3 overflow-x-auto">
        {bytes.length === 0 ? (
          <div className="py-10 text-center text-xs font-mono text-rose-400">
            Empty 0-byte buffer — wire parser rejects before slicing (expected {expectedTotal} B).
          </div>
        ) : (
          <div className="min-w-[600px] font-mono text-xs leading-6">
            {/* Column header */}
            <div className="grid grid-cols-[64px_1fr_144px] gap-4 pb-1.5 mb-1.5 border-b border-slate-800/80 text-[11px] text-slate-500 select-none">
              <span>OFFSET</span>
              <div className="grid grid-cols-16 gap-1">
                {Array.from({ length: 16 }, (_, c) => (
                  <span key={c} className="text-center">
                    {c.toString(16).padStart(2, '0')}
                  </span>
                ))}
              </div>
              <span>ASCII</span>
            </div>

            {rows.map(({ rowOffset, slice }) => (
              <div
                key={rowOffset}
                className="grid grid-cols-[64px_1fr_144px] gap-4 items-center hover:bg-slate-900/60 rounded px-0.5"
              >
                <span className="text-slate-500 tabular-nums select-none">
                  0x{rowOffset.toString(16).padStart(4, '0')}
                </span>

                <div className="grid grid-cols-16 gap-1">
                  {Array.from({ length: 16 }, (_, col) => {
                    if (col >= slice.length) {
                      return <span key={col} className="text-center text-slate-800">--</span>;
                    }
                    const absOff = rowOffset + col;
                    const byteVal = slice[col];
                    const isMutated = mutatedSet.has(absOff);
                    const isTrailing = absOff >= expectedTotal;
                    const isClassical = absOff < boundaryOffset;
                    const isHovered = hoveredOffset === absOff;

                    let cellClass = isClassical
                      ? 'text-cyan-300 bg-cyan-500/8'
                      : 'text-indigo-300 bg-indigo-500/8';
                    if (isTrailing || isMutated) {
                      cellClass = 'text-rose-200 bg-rose-500/30 ring-1 ring-rose-400/70 font-semibold';
                    }
                    if (isHovered) {
                      cellClass += ' ring-1 ring-slate-200';
                    }

                    return (
                      <button
                        key={col}
                        type="button"
                        onMouseEnter={() => setHoveredOffset(absOff)}
                        onMouseLeave={() => setHoveredOffset(null)}
                        onClick={() =>
                          onFlipByte?.(
                            activeBuffer === 'publicKey' ? 'pk' : 'sig',
                            absOff,
                          )
                        }
                        title={`Offset 0x${absOff.toString(16).padStart(4, '0')} (${absOff}) · Click to XOR 0x01`}
                        className={`text-center rounded-[3px] px-0.5 transition-colors cursor-pointer ${cellClass}`}
                      >
                        {byteVal.toString(16).padStart(2, '0')}
                      </button>
                    );
                  })}
                </div>

                <div className="text-slate-400 tracking-wider select-none truncate">
                  {Array.from(slice, (b) =>
                    b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.',
                  ).join('')}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Footer status: hover readout + pagination */}
      <div className="px-5 py-3 border-t border-slate-800 bg-slate-900/60 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="min-w-0 flex-1">
          {hoveredInfo ? (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-slate-300 tabular-nums">
              <span className="text-slate-400">
                Offset 0x{hoveredInfo.offset.toString(16).padStart(4, '0')} ({hoveredInfo.offset})
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span>
                0x{hoveredInfo.value.toString(16).padStart(2, '0')} (0b
                {hoveredInfo.value.toString(2).padStart(8, '0')})
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span
                className={
                  hoveredInfo.mutated || hoveredInfo.tone === 'trailing'
                    ? 'text-rose-400'
                    : hoveredInfo.tone === 'classical'
                      ? 'text-cyan-300'
                      : 'text-indigo-300'
                }
              >
                {hoveredInfo.segment}
                {hoveredInfo.mutated ? ' [MUTATED]' : ''}
              </span>
            </div>
          ) : (
            <span className="text-slate-400">
              Hover any byte for segment metadata · Click any byte to flip its LSB (XOR 0x01) live.
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0 tabular-nums">
          <span className="font-mono text-slate-400">
            Bytes {bytes.length === 0 ? '0' : `${clampedStart}–${windowEnd - 1}`} of{' '}
            {bytes.length.toLocaleString()}
          </span>
          <button
            type="button"
            disabled={clampedStart === 0}
            onClick={() => setWindowStart(Math.max(0, clampedStart - PAGE_BYTES))}
            className="p-1.5 rounded border border-slate-800 bg-slate-950 text-slate-300 hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
            aria-label="Previous byte window"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            disabled={windowEnd >= bytes.length}
            onClick={() => setWindowStart(Math.min(maxStart, clampedStart + PAGE_BYTES))}
            className="p-1.5 rounded border border-slate-800 bg-slate-950 text-slate-300 hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
            aria-label="Next byte window"
          >
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </section>
  );
};
