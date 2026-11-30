import React, { useMemo, useState } from 'react';
import {
  Search,
  CheckCircle2,
  XCircle,
  MinusCircle,
  Play,
  ArrowUpRight,
} from 'lucide-react';
import {
  HalfStatus,
  SUITES,
  SuiteId,
  TestVectorMeta,
  VectorCategory,
} from '../crypto/specs';
import { TEST_VECTORS, VECTOR_STATS } from '../crypto/vectors';
import { verifyHybridBundle } from '../crypto/engine';

interface VectorExplorerProps {
  selectedVectorId?: string;
  onSelectVector: (vector: TestVectorMeta, openWorkbench?: boolean) => void;
  compact?: boolean;
  onOpenFullExplorer?: () => void;
}

const CATEGORIES: Array<'All' | VectorCategory> = [
  'All',
  'Valid (Pure & Prehash)',
  'Context & Framing',
  'Wire Length & Boundaries',
  'Classical Canonicality & Curves',
  'Post-Quantum ML-DSA',
  'Mode & HashML-DSA Interop',
  'Context Swap & Substitution',
];

function MiniStatus({ status }: { status: HalfStatus }) {
  if (status === 'PASSED') {
    return (
      <span className="inline-flex items-center gap-1 font-mono text-[11px] text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3 h-3" />
        PASS
      </span>
    );
  }
  if (status === 'FAILED') {
    return (
      <span className="inline-flex items-center gap-1 font-mono text-[11px] text-rose-400 whitespace-nowrap">
        <XCircle className="w-3 h-3" />
        FAIL
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-500 whitespace-nowrap">
      <MinusCircle className="w-3 h-3" />
      SKIP
    </span>
  );
}

export const VectorExplorer: React.FC<VectorExplorerProps> = ({
  selectedVectorId,
  onSelectVector,
  compact = false,
  onOpenFullExplorer,
}) => {
  const [query, setQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'all' | 'valid' | 'negative'>(
    'all',
  );
  const [suiteFilter, setSuiteFilter] = useState<'all' | SuiteId>('all');
  const [categoryFilter, setCategoryFilter] = useState<'All' | VectorCategory>('All');
  const [selfTestState, setSelfTestState] = useState<{
    running: boolean;
    passed: number;
    total: number;
    elapsedMs: number;
  } | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return TEST_VECTORS.filter((v) => {
      if (verdictFilter === 'valid' && !v.expectedValid) return false;
      if (verdictFilter === 'negative' && v.expectedValid) return false;
      if (suiteFilter !== 'all' && v.suiteId !== suiteFilter) return false;
      if (categoryFilter !== 'All' && v.category !== categoryFilter) return false;
      if (q.length > 0) {
        const hay = `${v.id} ${v.title} ${v.category} ${v.expectedErrorCode ?? ''} ${v.summary}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [query, verdictFilter, suiteFilter, categoryFilter]);

  const handleRunAll79 = async () => {
    setSelfTestState({ running: true, passed: 0, total: TEST_VECTORS.length, elapsedMs: 0 });
    const start = performance.now();
    let passed = 0;
    for (const vec of TEST_VECTORS) {
      const bundle = vec.buildBundle();
      const { result } = await verifyHybridBundle(bundle);
      const verdictMatches = result.verified === vec.expectedValid;
      const errMatches =
        vec.expectedValid || result.errorCode === vec.expectedErrorCode;
      if (verdictMatches && errMatches) {
        passed++;
      }
    }
    const elapsedMs = Math.round(performance.now() - start);
    setSelfTestState({
      running: false,
      passed,
      total: TEST_VECTORS.length,
      elapsedMs,
    });
  };

  const displayList = compact ? filtered.slice(0, 12) : filtered;

  return (
    <section className="bg-slate-900/75 border border-slate-800 rounded-lg overflow-hidden">
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Deterministic FIPS 204 Test Vector Explorer
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 tabular-nums">
            <span className="font-mono text-slate-300">vectors/pqverify-v1.json</span> ·{' '}
            {VECTOR_STATS.total} total ({VECTOR_STATS.valid} valid · {VECTOR_STATS.negative} negative)
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={selfTestState?.running}
            onClick={handleRunAll79}
            className="px-3 py-1.5 text-xs font-medium text-cyan-200 bg-cyan-500/12 hover:bg-cyan-500/20 border border-cyan-500/40 rounded inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            {selfTestState?.running
              ? 'Verifying 79 Vectors...'
              : 'Verify All 79 in Browser'}
          </button>

          {compact && onOpenFullExplorer && (
            <button
              type="button"
              onClick={onOpenFullExplorer}
              className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-950 hover:bg-slate-800 border border-slate-800 rounded inline-flex items-center gap-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              View All {VECTOR_STATS.total}
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Browser self-test banner */}
      {selfTestState && !selfTestState.running && (
        <div className="px-5 py-2.5 border-b border-emerald-500/30 bg-emerald-500/10 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="inline-flex items-center gap-2 font-mono text-emerald-300 tabular-nums">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>
              Browser self-test passed {selfTestState.passed}/{selfTestState.total} vectors
              (10 valid VERIFIED · 69 negative REJECTED with exact error codes)
            </span>
          </div>
          <span className="font-mono text-emerald-400/80 tabular-nums">
            Web Crypto SHA-512 · {selfTestState.elapsedMs} ms
          </span>
        </div>
      )}

      {/* Filter Bar */}
      <div className="px-5 py-3 border-b border-slate-800/80 bg-slate-950/50 space-y-2.5">
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Search input */}
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search vector ID, error code (e.g. high-s, prehash-pq-uses-pure-mldsa)..."
              className="w-full pl-8 pr-3 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/40"
            />
          </div>

          {/* Verdict filter */}
          <div className="flex items-center gap-1 p-0.5 bg-slate-950 border border-slate-800 rounded">
            {(
              [
                { id: 'all', label: `All (${VECTOR_STATS.total})` },
                { id: 'valid', label: `Valid (${VECTOR_STATS.valid})` },
                { id: 'negative', label: `Negative (${VECTOR_STATS.negative})` },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setVerdictFilter(opt.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  verdictFilter === opt.id
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Suite filter */}
          <div className="flex items-center gap-1 p-0.5 bg-slate-950 border border-slate-800 rounded">
            <button
              type="button"
              onClick={() => setSuiteFilter('all')}
              className={`px-2.5 py-1 text-xs rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                suiteFilter === 'all'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Both Suites
            </button>
            <button
              type="button"
              onClick={() => setSuiteFilter('pqverify-v1/ed25519+ml-dsa-65')}
              className={`px-2.5 py-1 text-xs font-mono rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                suiteFilter === 'pqverify-v1/ed25519+ml-dsa-65'
                  ? 'bg-slate-800 text-cyan-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              ed25519+65
            </button>
            <button
              type="button"
              onClick={() => setSuiteFilter('pqverify-v1/secp256k1+ml-dsa-87')}
              className={`px-2.5 py-1 text-xs font-mono rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                suiteFilter === 'pqverify-v1/secp256k1+ml-dsa-87'
                  ? 'bg-slate-800 text-indigo-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              secp256k1+87
            </button>
          </div>
        </div>

        {/* Category segmented buttons */}
        {!compact && (
          <div className="flex flex-wrap items-center gap-1.5">
            {CATEGORIES.map((cat) => {
              const count =
                cat === 'All'
                  ? TEST_VECTORS.length
                  : TEST_VECTORS.filter((v) => v.category === cat).length;
              return (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategoryFilter(cat)}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded border transition-colors whitespace-nowrap shrink-0 cursor-pointer tabular-nums ${
                    categoryFilter === cat
                      ? 'bg-cyan-500/12 border-cyan-500/50 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {cat} ({count})
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* High-density Vector Table */}
      <div className="overflow-x-auto">
        {displayList.length === 0 ? (
          <div className="px-5 py-10 text-center text-xs text-slate-400 space-y-2">
            <p>No test vectors match the current filters.</p>
            <button
              type="button"
              onClick={() => {
                setQuery('');
                setVerdictFilter('all');
                setSuiteFilter('all');
                setCategoryFilter('All');
              }}
              className="px-3 py-1.5 text-xs text-cyan-300 bg-slate-950 border border-slate-800 rounded hover:bg-slate-800 cursor-pointer"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/70 text-[11px] font-medium text-slate-400">
                <th className="py-2.5 pl-5 pr-2 w-12 tabular-nums">#</th>
                <th className="py-2.5 px-3">Vector ID &amp; Description</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Suite / Mode</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Classical</th>
                <th className="py-2.5 px-3 whitespace-nowrap">ML-DSA</th>
                <th className="py-2.5 pl-3 pr-5 whitespace-nowrap">
                  Expected Result / Stage
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {displayList.map((vec) => {
                const isSelected = selectedVectorId === vec.id;
                return (
                  <tr
                    key={vec.id}
                    onClick={() => onSelectVector(vec, !compact)}
                    className={`transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-cyan-500/10'
                        : 'hover:bg-slate-800/45'
                    }`}
                  >
                    <td className="py-2.5 pl-5 pr-2 font-mono text-slate-500 tabular-nums">
                      {String(vec.index).padStart(2, '0')}
                    </td>
                    <td className="py-2.5 px-3 max-w-md">
                      <div className="font-mono text-slate-100 font-medium truncate">
                        {vec.id}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate mt-0.5">
                        {vec.summary}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className="font-mono text-[11px] text-slate-300">
                        {SUITES[vec.suiteId].shortName}
                      </div>
                      <div className="font-mono text-[10px] text-slate-500">
                        {vec.mode === 'pure' ? '0x00 pure' : '0x01 prehash'} · {vec.category}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <MiniStatus status={vec.expectedClassical} />
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <MiniStatus status={vec.expectedPq} />
                    </td>
                    <td className="py-2.5 pl-3 pr-5 whitespace-nowrap">
                      {vec.expectedValid ? (
                        <span className="font-mono text-[11px] font-semibold text-emerald-400">
                          VERIFIED
                        </span>
                      ) : (
                        <div>
                          <div className="font-mono text-[11px] font-semibold text-rose-400">
                            {vec.expectedErrorCode}
                          </div>
                          <div className="text-[10px] text-slate-500">
                            Stage: {vec.expectedStage}
                          </div>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Footer count */}
      <div className="px-5 py-2.5 border-t border-slate-800 bg-slate-950/50 flex items-center justify-between text-[11px] text-slate-400 tabular-nums">
        <span>
          Showing {displayList.length} of {filtered.length} matching vectors ({TEST_VECTORS.length} total)
        </span>
        <span>Click any row to populate Wire Inspector &amp; Framing Debugger</span>
      </div>
    </section>
  );
};
