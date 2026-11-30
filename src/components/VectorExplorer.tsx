import { useMemo, useRef, useState } from 'react';
import { CheckCircle2, Play, XCircle } from 'lucide-react';
import { CATEGORIES, categorize, runVector, VECTOR_SUMMARY, VECTORS, type VectorRun } from '../lib/vectors';
import { Button, CodeBadge, Panel } from './ui';

type Filter = { suite: string; category: string; outcome: 'all' | 'valid' | 'invalid'; query: string };

const SUITE_FILTERS = [
  { value: 'all', label: 'All suites' },
  { value: 'ed25519+ml-dsa-65', label: 'ed25519+ml-dsa-65' },
  { value: 'secp256k1+ml-dsa-87', label: 'secp256k1+ml-dsa-87' },
  { value: 'cross-suite', label: 'cross-suite' },
];

export function VectorExplorer({ selectedId, onSelect }: { selectedId?: string; onSelect: (id: string) => void }) {
  const [filter, setFilter] = useState<Filter>({ suite: 'all', category: 'all', outcome: 'all', query: '' });
  const [runs, setRuns] = useState<Record<string, VectorRun>>({});
  const [running, setRunning] = useState(false);
  const cancel = useRef(false);

  const rows = useMemo(
    () =>
      VECTORS.filter((v) => {
        if (filter.suite !== 'all' && !v.id.startsWith(`${filter.suite}/`)) return false;
        if (filter.category !== 'all' && categorize(v.id) !== filter.category) return false;
        if (filter.outcome === 'valid' && !v.expected.valid) return false;
        if (filter.outcome === 'invalid' && v.expected.valid) return false;
        const q = filter.query.trim().toLowerCase();
        return !q || v.id.includes(q) || (v.expected.error ?? 'valid').toLowerCase().includes(q) || v.comment.toLowerCase().includes(q);
      }),
    [filter],
  );

  // Verify in small slices so the tab stays responsive while ML-DSA runs.
  const runAll = () => {
    setRunning(true);
    cancel.current = false;
    setRuns({});
    let i = 0;
    const step = () => {
      if (cancel.current) return setRunning(false);
      const batch: Record<string, VectorRun> = {};
      for (const end = Math.min(i + 4, VECTORS.length); i < end; i++) batch[VECTORS[i].id] = runVector(VECTORS[i]);
      setRuns((prev) => ({ ...prev, ...batch }));
      if (i < VECTORS.length) setTimeout(step, 0);
      else setRunning(false);
    };
    setTimeout(step, 0);
  };

  const done = Object.values(runs);
  const passed = done.filter((r) => r.pass).length;
  const s = VECTOR_SUMMARY;
  const select = 'rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200';

  return (
    <Panel
      id="vectors"
      title={`Published test vectors (${s.total})`}
      subtitle={`vectors/pqverify-v1.json from the pqverify repository: ${s.valid} valid, ${s.invalid} invalid. Click a row to load it into the workbench.`}
      actions={
        <Button variant="primary" onClick={running ? () => (cancel.current = true) : runAll}>
          <Play className="h-3.5 w-3.5" /> {running ? 'Stop' : `Run all ${s.total} in this browser`}
        </Button>
      }
    >
      {done.length > 0 && (
        <p role="status" className={`mb-3 text-xs font-medium ${passed === done.length ? 'text-emerald-300' : 'text-rose-300'}`}>
          {passed}/{done.length} vectors passed{running ? ' so far' : ''} (valid flag and error code both match)
        </p>
      )}

      <div className="mb-3 flex flex-wrap gap-2">
        <select aria-label="Suite filter" className={select} value={filter.suite} onChange={(e) => setFilter({ ...filter, suite: e.target.value })}>
          {SUITE_FILTERS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
        <select aria-label="Group filter" className={select} value={filter.category} onChange={(e) => setFilter({ ...filter, category: e.target.value })}>
          <option value="all">All groups</option>
          {CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {c} ({s.byCategory[c]})
            </option>
          ))}
        </select>
        <select aria-label="Outcome filter" className={select} value={filter.outcome} onChange={(e) => setFilter({ ...filter, outcome: e.target.value as Filter['outcome'] })}>
          <option value="all">Valid and invalid</option>
          <option value="valid">Valid only ({s.valid})</option>
          <option value="invalid">Invalid only ({s.invalid})</option>
        </select>
        <input
          aria-label="Search vectors"
          placeholder="Search id, code or comment"
          className={`${select} min-w-48 flex-1`}
          value={filter.query}
          onChange={(e) => setFilter({ ...filter, query: e.target.value })}
        />
      </div>

      <div className="overflow-x-auto">
        <table className="w-full min-w-[720px] text-left text-xs">
          <thead className="text-[11px] uppercase tracking-wide text-slate-500">
            <tr>
              <th className="py-1.5 pr-3 font-medium">Vector id</th>
              <th className="py-1.5 pr-3 font-medium">Group</th>
              <th className="py-1.5 pr-3 font-medium">Mode</th>
              <th className="py-1.5 pr-3 font-medium">Expected</th>
              <th className="py-1.5 pr-3 font-medium">Result</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((v) => {
              const r = runs[v.id];
              return (
                <tr
                  key={v.id}
                  onClick={() => onSelect(v.id)}
                  className={`cursor-pointer border-t border-slate-800 align-top hover:bg-slate-800/50 ${selectedId === v.id ? 'bg-cyan-500/10' : ''}`}
                >
                  <td className="py-2 pr-3">
                    <button type="button" className="cursor-pointer text-left font-mono text-slate-200" onClick={(e) => (e.stopPropagation(), onSelect(v.id))}>
                      {v.id}
                    </button>
                    <div className="text-[11px] text-slate-500">{v.comment}</div>
                  </td>
                  <td className="py-2 pr-3 text-slate-400">{categorize(v.id)}</td>
                  <td className="py-2 pr-3 font-mono text-slate-400">{v.mode}</td>
                  <td className="py-2 pr-3">
                    <CodeBadge code={v.expected.error} />
                  </td>
                  <td className="py-2 pr-3">
                    {r ? (
                      <span className="inline-flex items-center gap-1">
                        {r.pass ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-label="pass" /> : <XCircle className="h-3.5 w-3.5 text-rose-400" aria-label="fail" />}
                        <CodeBadge code={r.actual.error} />
                      </span>
                    ) : (
                      <span className="text-slate-600">not run</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {rows.length === 0 && <p className="py-6 text-center text-xs text-slate-500">No vectors match these filters.</p>}
      </div>
    </Panel>
  );
}
