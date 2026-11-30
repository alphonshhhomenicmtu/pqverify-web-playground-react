import { useMemo } from 'react';
import { bytesToHex } from '../pqverify/encoding';
import { explainFraming, README_KAT, type Segment, type SegmentKind } from '../lib/framing';
import type { Bundle } from '../lib/bundle';
import { Button, Panel, shortHex } from './ui';

const KIND_STYLE: Record<SegmentKind, string> = {
  domain: 'border-violet-500/40 bg-violet-500/10 text-violet-200',
  suite: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200',
  mode: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  context: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  body: 'border-slate-500/40 bg-slate-500/10 text-slate-200',
  oid: 'border-fuchsia-500/40 bg-fuchsia-500/10 text-fuchsia-200',
  digest: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
  fips: 'border-orange-500/40 bg-orange-500/10 text-orange-200',
};

function SegmentTable({ segments, caption }: { segments: Segment[]; caption: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[560px] text-left text-xs">
        <caption className="sr-only">{caption}</caption>
        <thead className="text-[11px] uppercase tracking-wide text-slate-500">
          <tr>
            <th className="py-1.5 pr-3 font-medium">Offset</th>
            <th className="py-1.5 pr-3 font-medium">Len</th>
            <th className="py-1.5 pr-3 font-medium">Field</th>
            <th className="py-1.5 font-medium">Bytes (hex)</th>
          </tr>
        </thead>
        <tbody>
          {segments.map((s) => (
            <tr key={`${s.offset}-${s.label}`} className="border-t border-slate-800 align-top">
              <td className="py-1.5 pr-3 font-mono tabular-nums text-slate-500">{s.offset}</td>
              <td className="py-1.5 pr-3 font-mono tabular-nums text-slate-400">{s.bytes.length}</td>
              <td className="py-1.5 pr-3">
                <span className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[11px] ${KIND_STYLE[s.kind]}`}>{s.label}</span>
              </td>
              <td className="break-all py-1.5 font-mono text-slate-300">{s.bytes.length ? shortHex(s.bytes, 64) : <span className="text-slate-600">(empty)</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function FramingInspector({ bundle, onLoadKat, expanded }: { bundle: Bundle; onLoadKat?: () => void; expanded?: boolean }) {
  const f = useMemo(() => explainFraming(bundle.suite, bundle.mode, bundle.context, bundle.message), [bundle.suite, bundle.mode, bundle.context, bundle.message]);
  return (
    <Panel
      id="framing"
      title="M' framing inspector"
      subtitle="The exact bytes both halves sign, and the string ML-DSA signs internally (FIPS 204 Algorithms 2 and 4)."
      actions={onLoadKat && <Button onClick={onLoadKat}>Load README known answer</Button>}
    >
      {!f.ok ? (
        <p className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          <span className="font-mono">{f.error}</span>: {f.reason} The verifier stops before building M'.
        </p>
      ) : (
        <div className="space-y-6">
          <div>
            <h3 className="mb-2 text-xs font-semibold text-slate-200">
              M' <span className="font-mono font-normal text-slate-500">({f.mPrime.length} bytes)</span>
              {bundle.suite === README_KAT.suite && bytesToHex(f.mPrime) === README_KAT.mPrimeHex && f.digest && bytesToHex(f.digest) === README_KAT.digestHex && (
                <span className="ml-2 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[11px] font-normal text-emerald-300">M' and SHA-512(M') match the README known answer</span>
              )}
            </h3>
            <SegmentTable segments={f.mPrimeSegments} caption="M' segments" />
          </div>

          <div>
            <h3 className="mb-2 text-xs font-semibold text-slate-200">
              {f.mode === 'prehash' ? "HashML-DSA input M'' (FIPS 204 Algorithm 4, PH = SHA-512)" : "ML-DSA input M'' (FIPS 204 Algorithm 2)"}{' '}
              <span className="font-mono font-normal text-slate-500">({f.mDoublePrime.length} bytes)</span>
            </h3>
            <SegmentTable segments={f.mDoublePrimeSegments} caption="M'' segments" />
            <p className="mt-2 text-[11px] text-slate-500">
              The context appears twice: inside M' and as the FIPS 204 ctx. The mode is also separated twice: by the mode byte in M' and by the FIPS 204 domain byte.
            </p>
          </div>

          {f.mode === 'prehash' && f.digest && f.wrongDigest && (
            <div className="rounded-md border border-amber-500/30 bg-amber-500/5 p-3">
              <h3 className="text-xs font-semibold text-amber-200">Prehash pitfall: the message is hashed twice</h3>
              <p className="mt-1 text-[11px] text-slate-400">
                A HashML-DSA API that takes a digest must receive SHA-512(M'). Passing SHA-512(message) is the most likely interop bug and fails every prehash vector.
              </p>
              <dl className="mt-2 space-y-1.5 font-mono text-[11px]">
                <div>
                  <dt className="text-emerald-300">correct: SHA-512(M')</dt>
                  <dd className="break-all text-slate-300">{bytesToHex(f.digest)}</dd>
                </div>
                <div>
                  <dt className="text-rose-300">wrong: SHA-512(message)</dt>
                  <dd className="break-all text-slate-500">{bytesToHex(f.wrongDigest)}</dd>
                </div>
              </dl>
            </div>
          )}

          {expanded && (
            <div>
              <h3 className="mb-2 text-xs font-semibold text-slate-200">Full M' (hex)</h3>
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-300">{bytesToHex(f.mPrime)}</pre>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}
