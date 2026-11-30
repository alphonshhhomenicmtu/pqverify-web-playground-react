import { CheckCircle2, CircleDashed, XCircle } from 'lucide-react';
import type { VerifyResult } from '../pqverify/verify';
import { ERROR_INFO, STAGES, traceStages } from '../lib/errors';
import { Panel } from './ui';

function Half({ name, ok, reached }: { name: string; ok: boolean; reached: boolean }) {
  const tone = !reached ? 'text-slate-500 border-slate-800' : ok ? 'text-emerald-300 border-emerald-500/30' : 'text-rose-300 border-rose-500/30';
  return (
    <div className={`rounded-md border px-3 py-2 ${tone}`}>
      <div className="text-[11px] uppercase tracking-wide text-slate-400">{name}</div>
      <div className="font-mono text-sm font-semibold">{!reached ? 'not evaluated' : ok ? 'verified' : 'failed'}</div>
    </div>
  );
}

export function Verdict({ result, classicalName, pqName }: { result: VerifyResult; classicalName: string; pqName: string }) {
  const trace = traceStages(result.error);
  const halvesReached = trace.components !== 'not-reached';
  return (
    <Panel id="verdict" title="Verdict" subtitle="Live output of verifyHybrid() running in this tab.">
      <div role="status" aria-live="polite" className={`flex items-center gap-2 text-lg font-semibold ${result.valid ? 'text-emerald-300' : 'text-rose-300'}`}>
        {result.valid ? <CheckCircle2 className="h-5 w-5" /> : <XCircle className="h-5 w-5" />}
        {result.valid ? 'VALID' : 'INVALID'}
        {result.error && <span className="font-mono text-sm">{result.error}</span>}
      </div>
      {result.error && <p className="mt-1 text-xs text-slate-400">{ERROR_INFO[result.error].meaning}</p>}

      <div className="mt-4 grid grid-cols-2 gap-2">
        <Half name={classicalName} ok={result.classical} reached={halvesReached} />
        <Half name={pqName} ok={result.pq} reached={halvesReached} />
      </div>

      <ol className="mt-5 space-y-2">
        {STAGES.map((s) => {
          const st = trace[s.id];
          const Icon = st === 'pass' ? CheckCircle2 : st === 'fail' ? XCircle : CircleDashed;
          const tone = st === 'pass' ? 'text-emerald-400' : st === 'fail' ? 'text-rose-400' : 'text-slate-600';
          return (
            <li key={s.id} className="flex gap-2.5">
              <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${tone}`} aria-label={st} />
              <div>
                <div className={`text-xs font-medium ${st === 'not-reached' ? 'text-slate-500' : 'text-slate-200'}`}>
                  {s.step}. {s.title}
                </div>
                <div className="text-[11px] text-slate-500">{s.detail}</div>
              </div>
            </li>
          );
        })}
      </ol>
    </Panel>
  );
}
