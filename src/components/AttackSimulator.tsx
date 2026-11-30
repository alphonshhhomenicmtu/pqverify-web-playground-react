import { useEffect, useState } from 'react';
import { CheckCircle2, Play, XCircle } from 'lucide-react';
import { ATTACKS, makeEnv, runAttack, scenarioIsSignable, type AttackOutcome } from '../lib/attacks';
import type { Bundle } from '../lib/bundle';
import { Button, CodeBadge, Panel } from './ui';

/** `bundle` supplies the scenario (suite, mode, context, message) that gets signed and attacked. */
export function AttackSimulator({ bundle, onOpen }: { bundle: Bundle; onOpen: (b: Bundle) => void }) {
  const [outcomes, setOutcomes] = useState<Record<string, AttackOutcome>>({});
  const signable = scenarioIsSignable(bundle.suite, bundle.mode, bundle.context);

  // A new scenario invalidates old results.
  useEffect(() => setOutcomes({}), [bundle.suite, bundle.mode, bundle.context, bundle.message]);

  const run = (ids: string[]) => {
    if (!scenarioIsSignable(bundle.suite, bundle.mode, bundle.context)) return;
    const env = makeEnv({ suite: bundle.suite, mode: bundle.mode as 'pure' | 'prehash', context: bundle.context, message: bundle.message });
    const next: Record<string, AttackOutcome> = {};
    for (const a of ATTACKS) if (ids.includes(a.id)) next[a.id] = runAttack(a, env);
    setOutcomes((prev) => ({ ...prev, ...next }));
    return next;
  };

  const done = Object.values(outcomes);
  const passed = done.filter((o) => o.pass).length;

  return (
    <Panel
      id="attacks"
      title="Negative attack simulator"
      subtitle="Each attack signs the current inputs with the demo key, mutates the result, and runs the real verifier. Expected codes are the ones the spec requires."
      actions={
        <Button variant="primary" disabled={!signable} onClick={() => run(ATTACKS.map((a) => a.id))}>
          <Play className="h-3.5 w-3.5" /> Run all {ATTACKS.length}
        </Button>
      }
    >
      {!signable && <p className="mb-3 text-xs text-amber-300">Attacks need a known suite, mode pure or prehash, and a 1 to 255 byte context.</p>}
      {done.length > 0 && (
        <p className={`mb-3 text-xs font-medium ${passed === done.length ? 'text-emerald-300' : 'text-rose-300'}`}>
          {passed}/{done.length} attacks produced the expected code
        </p>
      )}
      <ul className="divide-y divide-slate-800">
        {ATTACKS.map((a) => {
          const o = outcomes[a.id];
          return (
            <li key={a.id} className="flex flex-wrap items-start justify-between gap-2 py-2.5">
              <div className="min-w-0 flex-1">
                <div className="text-xs font-medium text-slate-200">{a.title}</div>
                <div className="text-[11px] text-slate-500">{a.detail}</div>
                <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                  expected <CodeBadge code={a.expected} />
                  {o && (
                    <>
                      got <CodeBadge code={o.result.error} />
                      {o.pass ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-label="matches" /> : <XCircle className="h-3.5 w-3.5 text-rose-400" aria-label="mismatch" />}
                    </>
                  )}
                </div>
              </div>
              <div className="flex shrink-0 gap-1.5">
                <Button disabled={!signable} onClick={() => run([a.id])}>
                  Run
                </Button>
                <Button
                  disabled={!signable || (o ? !o.bundle : a.id === 'input-type' || a.id === 'internal')}
                  title={a.id === 'input-type' || a.id === 'internal' ? 'This input is not a set of byte arrays, so it cannot be shown in the workbench.' : undefined}
                  onClick={() => {
                    const out = o ?? run([a.id])?.[a.id];
                    if (out?.bundle) onOpen(out.bundle);
                  }}
                >
                  Open
                </Button>
              </div>
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}
