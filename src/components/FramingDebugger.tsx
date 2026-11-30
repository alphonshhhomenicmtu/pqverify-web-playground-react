import React, { useState } from 'react';
import { AlertTriangle, CheckCircle2, XCircle, Layers } from 'lucide-react';
import {
  FramingBreakdown,
  FramingSegment,
  HybridBundle,
  SegmentColor,
  SUITE_LIST,
  SuiteId,
  VerifyMode,
} from '../crypto/specs';
import { bytesToHex, bytesToUtf8 } from '../crypto/engine';

interface FramingDebuggerProps {
  bundle: HybridBundle;
  framing: FramingBreakdown | null;
  onChangeSuite: (suiteId: SuiteId) => void;
  onChangeMode: (mode: VerifyMode) => void;
  onChangeContext: (ctxText: string) => void;
  onChangeMessage: (msgText: string) => void;
  expanded?: boolean;
}

const SEGMENT_STYLES: Record<
  SegmentColor,
  { border: string; bg: string; label: string; text: string }
> = {
  domain: {
    border: 'border-slate-600/80',
    bg: 'bg-slate-800/70',
    label: 'text-slate-300',
    text: 'text-slate-100',
  },
  suite: {
    border: 'border-cyan-500/45',
    bg: 'bg-cyan-500/12',
    label: 'text-cyan-300',
    text: 'text-cyan-100',
  },
  mode: {
    border: 'border-amber-500/45',
    bg: 'bg-amber-500/12',
    label: 'text-amber-300',
    text: 'text-amber-100',
  },
  context: {
    border: 'border-emerald-500/45',
    bg: 'bg-emerald-500/12',
    label: 'text-emerald-300',
    text: 'text-emerald-100',
  },
  body: {
    border: 'border-indigo-500/45',
    bg: 'bg-indigo-500/12',
    label: 'text-indigo-300',
    text: 'text-indigo-100',
  },
  oid: {
    border: 'border-sky-500/45',
    bg: 'bg-sky-500/12',
    label: 'text-sky-300',
    text: 'text-sky-100',
  },
  hash: {
    border: 'border-violet-500/45',
    bg: 'bg-violet-500/14',
    label: 'text-violet-300',
    text: 'text-violet-100',
  },
  error: {
    border: 'border-rose-500/60',
    bg: 'bg-rose-500/18',
    label: 'text-rose-300',
    text: 'text-rose-100',
  },
};

function previewBytesHex(bytes: Uint8Array, maxBytes = 40): string {
  if (bytes.length === 0) return '(empty · 0 B)';
  if (bytes.length <= maxBytes) return bytesToHex(bytes, true);
  return `${bytesToHex(bytes.subarray(0, 24), true)} … ${bytesToHex(bytes.subarray(bytes.length - 8), true)}`;
}

const SegmentStrip: React.FC<{
  segments: FramingSegment[];
  activeId: string | null;
  onHover: (seg: FramingSegment | null) => void;
}> = ({ segments, activeId, onHover }) => (
  <div className="flex flex-wrap gap-1.5">
    {segments.map((seg) => {
      const style = SEGMENT_STYLES[seg.color];
      const isFocused = activeId === seg.id;
      return (
        <button
          key={seg.id}
          type="button"
          onMouseEnter={() => onHover(seg)}
          onFocus={() => onHover(seg)}
          onClick={() => onHover(seg)}
          className={`text-left px-2.5 py-2 rounded border transition-colors cursor-pointer max-w-full ${style.border} ${style.bg} ${
            isFocused ? 'ring-1 ring-slate-200' : ''
          }`}
        >
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium">
            <span className={`${style.label} whitespace-nowrap`}>{seg.label}</span>
            <span className="font-mono text-slate-400 tabular-nums whitespace-nowrap">
              {seg.bytes.length} B
            </span>
          </div>
          <div className={`font-mono text-[11px] mt-1 break-all ${style.text}`}>
            {previewBytesHex(seg.bytes, 16)}
          </div>
        </button>
      );
    })}
  </div>
);

export const FramingDebugger: React.FC<FramingDebuggerProps> = ({
  bundle,
  framing,
  onChangeSuite,
  onChangeMode,
  onChangeContext,
  onChangeMessage,
  expanded = false,
}) => {
  const [selectedMPrimeSeg, setSelectedMPrimeSeg] = useState<FramingSegment | null>(
    null,
  );
  const [selectedMdpSeg, setSelectedMdpSeg] = useState<FramingSegment | null>(null);
  const [showInteropDiff, setShowInteropDiff] = useState<boolean>(true);

  const contextStr = bytesToUtf8(bundle.context);
  const messageStr = bytesToUtf8(bundle.message);
  const ctxLen = bundle.context.length;
  const ctxInvalid = ctxLen === 0 || ctxLen > 255;

  return (
    <section className="bg-slate-900/75 border border-slate-800 rounded-lg overflow-hidden">
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            M′ Framing & Prehash Double-Hashing Debugger
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Live Web Crypto <span className="font-mono text-slate-300">SHA-512</span> construction for{' '}
            <span className="font-mono text-slate-300">M′</span> and FIPS 204{' '}
            <span className="font-mono text-slate-300">M″</span>
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs font-mono tabular-nums">
          {framing?.valid ? (
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <CheckCircle2 className="w-4 h-4" />
              VALID FRAMING · {framing.mPrime.length} B M′
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 text-rose-400 font-semibold">
              <XCircle className="w-4 h-4" />
              {framing?.errorCode ?? 'INVALID FRAMING'}
            </span>
          )}
        </div>
      </div>

      {/* Interactive Builder Inputs */}
      <div className="px-5 py-4 border-b border-slate-800/80 grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="space-y-3">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Suite ID (out-of-band, bound into M′)
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
              {SUITE_LIST.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => onChangeSuite(s.id)}
                  className={`px-3 py-2 text-left rounded border text-xs transition-colors cursor-pointer ${
                    bundle.suiteId === s.id && !bundle.rawSuiteOverride
                      ? 'bg-cyan-500/12 border-cyan-500/50 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <div className="font-semibold truncate">{s.shortName}</div>
                  <div className="font-mono text-[10px] text-slate-400 tabular-nums mt-0.5">
                    PK {s.hybridPkLen} B · Sig {s.hybridSigLen} B
                  </div>
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Mode Byte (<span className="font-mono">u8(mode)</span>)
            </label>
            <div className="grid grid-cols-2 gap-1.5">
              <button
                type="button"
                onClick={() => onChangeMode('pure')}
                className={`px-3 py-2 text-left rounded border text-xs transition-colors cursor-pointer ${
                  bundle.mode === 'pure' && bundle.rawModeOverride === undefined
                    ? 'bg-amber-500/12 border-amber-500/50 text-amber-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                <div className="font-mono font-semibold">0x00 · pure</div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  body = message · Pure ML-DSA
                </div>
              </button>
              <button
                type="button"
                onClick={() => onChangeMode('prehash')}
                className={`px-3 py-2 text-left rounded border text-xs transition-colors cursor-pointer ${
                  bundle.mode === 'prehash' && bundle.rawModeOverride === undefined
                    ? 'bg-amber-500/12 border-amber-500/50 text-amber-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                <div className="font-mono font-semibold">0x01 · prehash</div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  body = SHA-512(msg) · HashML-DSA
                </div>
              </button>
            </div>
          </div>
        </div>

        <div className="space-y-3">
          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label
                htmlFor="pqverify-context-input"
                className="text-xs font-medium text-slate-300"
              >
                Domain Context (1–255 bytes required)
              </label>
              <span
                className={`text-xs font-mono tabular-nums ${
                  ctxInvalid ? 'text-rose-400 font-semibold' : 'text-emerald-400'
                }`}
              >
                {ctxLen} / 255 B {ctxLen === 0 ? '(REJECTED)' : ctxLen > 255 ? '(OVERFLOW)' : ''}
              </span>
            </div>
            <input
              id="pqverify-context-input"
              type="text"
              value={contextStr}
              onChange={(e) => onChangeContext(e.target.value)}
              placeholder="Enter 1–255 byte domain context (empty is rejected)..."
              className={`w-full px-3 py-2 rounded bg-slate-950 border font-mono text-xs text-slate-100 focus:outline-none focus-visible:ring-2 ${
                ctxInvalid
                  ? 'border-rose-500/70 focus-visible:ring-rose-500/40'
                  : 'border-slate-800 focus-visible:ring-cyan-500/40'
              }`}
            />
            {ctxInvalid && (
              <p className="text-[11px] text-rose-400 mt-1">
                {ctxLen === 0
                  ? 'ERR_EMPTY_CONTEXT: pqverify v1 unconditionally rejects 0-byte context.'
                  : 'ERR_CONTEXT_TOO_LONG: Context exceeds u8(len(context)) 255-byte limit.'}
              </p>
            )}
          </div>

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label
                htmlFor="pqverify-message-input"
                className="text-xs font-medium text-slate-300"
              >
                Message Payload
              </label>
              <span className="text-xs font-mono text-slate-400 tabular-nums">
                {bundle.message.length.toLocaleString()} B
              </span>
            </div>
            <textarea
              id="pqverify-message-input"
              rows={expanded ? 3 : 2}
              value={messageStr}
              onChange={(e) => onChangeMessage(e.target.value)}
              placeholder="Raw message bytes (0-byte message is valid)"
              className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-800 font-mono text-xs text-slate-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/40 resize-none"
            />
          </div>
        </div>
      </div>

      {/* M' Byte-by-Byte Color-Coded Breakdown */}
      {framing && (
        <div className="px-5 py-4 space-y-5">
          {/* M' section */}
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-slate-200">
                1. Framed Message <span className="font-mono text-cyan-300">M′</span> (signed by Classical Half &amp; input to ML-DSA)
              </div>
              <div className="text-xs font-mono text-slate-400 tabular-nums">
                Total: {framing.mPrime.length.toLocaleString()} B
              </div>
            </div>

            <div className="font-mono text-[11px] text-slate-400 bg-slate-950 border border-slate-800/80 rounded px-3 py-2 overflow-x-auto whitespace-nowrap">
              M′ = &quot;PQVERIFY-V1&quot; || 0x00 || u8(len(suite_id)) || suite_id || u8(mode) || u8(len(context)) || context ||{' '}
              <span className="text-indigo-300">
                {bundle.mode === 'prehash' ? 'SHA-512(message)' : 'message'}
              </span>
            </div>

            <SegmentStrip
              segments={framing.mPrimeSegments}
              activeId={selectedMPrimeSeg?.id ?? null}
              onHover={setSelectedMPrimeSeg}
            />

            {selectedMPrimeSeg && (
              <div className="bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-200">
                    {selectedMPrimeSeg.label}
                  </span>
                  <span className="font-mono text-slate-400 tabular-nums">
                    Offset {selectedMPrimeSeg.offset}..
                    {selectedMPrimeSeg.offset + Math.max(0, selectedMPrimeSeg.bytes.length - 1)}{' '}
                    ({selectedMPrimeSeg.bytes.length} B)
                  </span>
                </div>
                <p className="text-slate-400">{selectedMPrimeSeg.description}</p>
                <div className="font-mono text-[11px] text-slate-300 break-all pt-1">
                  {previewBytesHex(selectedMPrimeSeg.bytes, 64)}
                </div>
              </div>
            )}
          </div>

          {/* FIPS 204 M'' section */}
          <div className="pt-4 border-t border-slate-800/80 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-slate-200">
                2. FIPS 204 ML-DSA Internal Framing <span className="font-mono text-indigo-300">M″</span>{' '}
                ({bundle.mode === 'prehash' ? 'HashML-DSA · Algorithm 4' : 'Pure ML-DSA · Algorithm 2'})
              </div>
              <div className="text-xs font-mono text-slate-400 tabular-nums">
                Total: {framing.mDoublePrime.length.toLocaleString()} B
              </div>
            </div>

            <div className="font-mono text-[11px] text-slate-400 bg-slate-950 border border-slate-800/80 rounded px-3 py-2 overflow-x-auto whitespace-nowrap">
              {bundle.mode === 'prehash' ? (
                <>
                  M″ = <span className="text-amber-300">0x01</span> || u8(len(context)) || context ||{' '}
                  <span className="text-sky-300">DER_OID_SHA512 (06 09 60 86 48 01 65 03 04 02 03)</span> ||{' '}
                  <span className="text-violet-300 font-semibold">SHA-512(M′)</span>
                </>
              ) : (
                <>
                  M″ = <span className="text-amber-300">0x00</span> || u8(len(context)) || context ||{' '}
                  <span className="text-indigo-300 font-semibold">M′</span>
                </>
              )}
            </div>

            <SegmentStrip
              segments={framing.mDoublePrimeSegments}
              activeId={selectedMdpSeg?.id ?? null}
              onHover={setSelectedMdpSeg}
            />

            {selectedMdpSeg && (
              <div className="bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-200">{selectedMdpSeg.label}</span>
                  <span className="font-mono text-slate-400 tabular-nums">
                    Offset {selectedMdpSeg.offset} ({selectedMdpSeg.bytes.length} B)
                  </span>
                </div>
                <p className="text-slate-400">{selectedMdpSeg.description}</p>
                <div className="font-mono text-[11px] text-slate-300 break-all pt-1">
                  {previewBytesHex(selectedMdpSeg.bytes, 64)}
                </div>
              </div>
            )}
          </div>

          {/* Double-Hashing Interop Trap Comparator */}
          <div className="pt-4 border-t border-slate-800/80">
            <div className="flex items-center justify-between gap-3 mb-2.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                Prehash Double-Hashing Interop Trap: SHA-512(M′) vs SHA-512(message)
              </div>
              <button
                type="button"
                onClick={() => setShowInteropDiff((v) => !v)}
                className="text-xs text-slate-400 hover:text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {showInteropDiff ? 'Hide Diff' : 'Show Diff'}
              </button>
            </div>

            {showInteropDiff && (
              <div className="bg-slate-950 border border-slate-800 rounded-md p-3.5 space-y-3 text-xs">
                <p className="text-slate-300 leading-relaxed">
                  In <span className="font-mono text-amber-300">prehash (0x01)</span> mode, hashing occurs{' '}
                  <span className="font-semibold text-slate-100">twice</span>: first{' '}
                  <span className="font-mono text-indigo-300">body = SHA-512(message)</span> is embedded inside{' '}
                  <span className="font-mono text-cyan-300">M′</span>, and then FIPS 204 HashML-DSA hashes the{' '}
                  <span className="font-semibold text-slate-100">entire framed M′</span> to compute{' '}
                  <span className="font-mono text-violet-300">SHA-512(M′)</span>. Passing{' '}
                  <span className="font-mono text-rose-300">SHA-512(message)</span> directly into HashML-DSA omits{' '}
                  <span className="font-mono">&quot;PQVERIFY-V1&quot;</span>, <span className="font-mono">suite_id</span>, and{' '}
                  <span className="font-mono">mode</span>, diverging at byte offset{' '}
                  <span className="font-mono text-slate-100 tabular-nums">{framing.divergenceOffset}</span> and breaking interop.
                </p>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  <div className="p-3 rounded border border-emerald-500/35 bg-emerald-500/5 space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-emerald-300 inline-flex items-center gap-1.5">
                        <Layers className="w-3.5 h-3.5" />
                        Correct · SHA-512(M′)
                      </span>
                      <span className="font-mono text-[11px] text-emerald-400/80 tabular-nums">
                        64 B · VERIFIES
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-emerald-200/90 break-all leading-relaxed">
                      {bytesToHex(framing.sha512MPrime, true)}
                    </div>
                  </div>

                  <div className="p-3 rounded border border-rose-500/40 bg-rose-500/5 space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-rose-300 inline-flex items-center gap-1.5">
                        <XCircle className="w-3.5 h-3.5" />
                        Broken · SHA-512(message)
                      </span>
                      <span className="font-mono text-[11px] text-rose-400 tabular-nums">
                        64 B · ERR_PQ_PREHASH_RAW_DIGEST
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-rose-200/90 break-all leading-relaxed">
                      {bytesToHex(framing.sha512Message, true)}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
};
