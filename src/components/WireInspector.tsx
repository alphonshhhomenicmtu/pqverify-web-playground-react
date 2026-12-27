import { useEffect, useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { getSuite, type Suite } from '../pqverify/suites';
import type { Bundle } from '../lib/bundle';
import { diffOffsets } from '../lib/bundle';
import { Panel } from './ui';

type Buffer = 'signature' | 'publicKey';

const ROW = 16;
const PAGE = ROW * 16;

/** ML-DSA field sizes per FIPS 204 Table 2 (c-tilde, z, hint) and pk (rho, t1). */
const MLDSA_LAYOUT = {
  'ml-dsa-65': { cTilde: 48, z: 3200, hint: 61, rho: 32, t1: 1920 },
  'ml-dsa-87': { cTilde: 64, z: 4480, hint: 83, rho: 32, t1: 2560 },
} as const;

export function describeOffset(suite: Suite | null, buffer: Buffer, offset: number): { label: string; region: 'classical' | 'pq' | 'extra' } {
  if (!suite) return { label: 'unknown suite: no layout', region: 'extra' };
  if (!Number.isInteger(offset) || offset < 0) return { label: 'invalid offset', region: 'extra' };
  const c = suite.classical;
  const l = MLDSA_LAYOUT[suite.pq.name];
  const isEd = c.name === 'ed25519';
  if (buffer === 'publicKey') {
    if (offset >= suite.publicKeyLength) return { label: 'beyond the suite length', region: 'extra' };
    if (offset < c.publicKeyLength) {
      if (isEd) return { label: 'Ed25519 public key (compressed y, sign of x in bit 255)', region: 'classical' };
      return { label: offset === 0 ? 'SEC1 prefix (0x02 or 0x03)' : 'secp256k1 x coordinate', region: 'classical' };
    }
    const q = offset - c.publicKeyLength;
    return { label: q < l.rho ? `${suite.pq.name} pk: rho` : `${suite.pq.name} pk: t1`, region: 'pq' };
  }
  if (offset >= suite.signatureLength) return { label: 'beyond the suite length', region: 'extra' };
  if (offset < c.signatureLength) {
    if (isEd) return { label: offset < 32 ? 'Ed25519 R (point)' : 'Ed25519 S (scalar, must be < L)', region: 'classical' };
    return { label: offset < 32 ? 'ECDSA r (1 <= r < n)' : 'ECDSA s (1 <= s <= n/2)', region: 'classical' };
  }
  const q = offset - c.signatureLength;
  if (q < l.cTilde) return { label: `${suite.pq.name} sig: c-tilde (commitment hash)`, region: 'pq' };
  if (q < l.cTilde + l.z) return { label: `${suite.pq.name} sig: z (response)`, region: 'pq' };
  return { label: `${suite.pq.name} sig: h (hint encoding)`, region: 'pq' };
}

export function WireInspector({ bundle, reference, onFlipBit }: { bundle: Bundle; reference: Bundle | null; onFlipBit: (buffer: Buffer, offset: number) => void }) {
  const [buffer, setBuffer] = useState<Buffer>('signature');
  const [page, setPage] = useState(0);
  const [hover, setHover] = useState<number | null>(null);
  const suite = getSuite(bundle.suite);
  const bytes = bundle[buffer];
  const expected = suite ? (buffer === 'signature' ? suite.signatureLength : suite.publicKeyLength) : null;
  const split = suite ? (buffer === 'signature' ? suite.classical.signatureLength : suite.classical.publicKeyLength) : null;

  const changed = useMemo(() => (reference ? diffOffsets(bytes, reference[buffer]) : []), [bytes, reference, buffer]);
  const changedSet = useMemo(() => new Set(changed), [changed]);
  const pages = Math.max(1, Math.ceil(bytes.length / PAGE));

  // Jump to the first changed byte when a new bundle arrives.
  useEffect(() => {
    setPage(changed.length ? Math.min(Math.floor(changed[0] / PAGE), pages - 1) : 0);
    // Only on bundle/buffer change, not on every diff recomputation.
  }, [bundle, buffer]);

  const start = page * PAGE;
  const rows: number[] = [];
  for (let o = start; o < Math.min(bytes.length, start + PAGE); o += ROW) rows.push(o);
  const info = hover !== null ? describeOffset(suite, buffer, hover) : null;

  return (
    <Panel
      id="wire"
      title="Wire inspector"
      subtitle="Hybrid blobs are plain concatenations with fixed lengths: classical || ML-DSA. Click any byte to flip its lowest bit."
      actions={
        <div role="tablist" aria-label="Buffer" className="flex rounded-md border border-slate-700 p-0.5">
          {(['signature', 'publicKey'] as const).map((b) => (
            <button
              key={b}
              role="tab"
              aria-selected={buffer === b}
              type="button"
              onClick={() => setBuffer(b)}
              className={`cursor-pointer rounded px-2.5 py-1 text-xs ${buffer === b ? 'bg-slate-700 text-slate-100' : 'text-slate-400 hover:text-slate-200'}`}
            >
              {b === 'signature' ? 'Signature' : 'Public key'}
            </button>
          ))}
        </div>
      }
    >
      <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
        <span className="font-mono tabular-nums text-slate-300">
          {bytes.length} B{expected !== null && <span className={bytes.length === expected ? 'text-emerald-400' : 'text-rose-400'}> / {expected} B expected</span>}
        </span>
        {split !== null && <span className="text-slate-500">classical: bytes 0..{split - 1}, ML-DSA: from {split}</span>}
        {changed.length > 0 && <span className="text-amber-300">{changed.length >= 4096 ? '4096+' : changed.length} byte(s) differ from the honest signature</span>}
      </div>

      <div className="overflow-x-auto">
        <div className="min-w-[620px] font-mono text-[11px] leading-5" onMouseLeave={() => setHover(null)}>
          {rows.map((rowStart) => (
            <div key={rowStart} className="flex">
              <span className="w-14 shrink-0 tabular-nums text-slate-600">{rowStart.toString(16).padStart(4, '0')}</span>
              {Array.from({ length: ROW }, (_, i) => rowStart + i)
                .filter((o) => o < bytes.length)
                .map((o) => {
                  const region = describeOffset(suite, buffer, o).region;
                  const tone = changedSet.has(o)
                    ? 'bg-amber-500/30 text-amber-100'
                    : region === 'classical'
                      ? 'text-cyan-300'
                      : region === 'pq'
                        ? 'text-violet-300'
                        : 'text-rose-300';
                  return (
                    <button
                      key={o}
                      type="button"
                      aria-label={`Flip bit 0 of ${buffer} byte ${o}`}
                      onMouseEnter={() => setHover(o)}
                      onFocus={() => setHover(o)}
                      onClick={() => onFlipBit(buffer, o)}
                      className={`w-6 cursor-pointer rounded-sm text-center hover:bg-slate-700 ${tone} ${o === split ? 'border-l border-slate-500' : ''}`}
                    >
                      {bytes[o].toString(16).padStart(2, '0')}
                    </button>
                  );
                })}
            </div>
          ))}
          {bytes.length === 0 && <p className="text-slate-500">(empty)</p>}
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
        <p className="min-h-4 text-xs text-slate-400">{info && hover !== null ? `offset ${hover} (0x${hover.toString(16)}): ${info.label}` : 'Hover a byte to see which field it belongs to.'}</p>
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <button type="button" aria-label="Previous page" disabled={page === 0} onClick={() => setPage(page - 1)} className="cursor-pointer rounded border border-slate-700 p-1 disabled:opacity-30">
            <ChevronLeft className="h-3.5 w-3.5" />
          </button>
          <span className="tabular-nums">
            {page + 1} / {pages}
          </span>
          <button type="button" aria-label="Next page" disabled={page >= pages - 1} onClick={() => setPage(page + 1)} className="cursor-pointer rounded border border-slate-700 p-1 disabled:opacity-30">
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </Panel>
  );
}
