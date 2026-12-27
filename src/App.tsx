import { useMemo, useState } from 'react';
import { ExternalLink, RotateCcw } from 'lucide-react';
import { utf8Bytes, type Mode } from './pqverify/encoding';
import { getSuite, isSuiteId } from './pqverify/suites';
import { verifyHybrid } from './pqverify/verify';
import { initialBundle, signDemoBundle, type Bundle } from './lib/bundle';
import { README_KAT } from './lib/framing';
import { decodeVector, VECTOR_SUMMARY, VECTORS } from './lib/vectors';
import { scenarioIsSignable } from './lib/attacks';
import { AttackSimulator } from './components/AttackSimulator';
import { FramingInspector } from './components/FramingInspector';
import { ScenarioEditor } from './components/ScenarioEditor';
import { LIBRARY_URL, SpecReference } from './components/SpecReference';
import { VectorExplorer } from './components/VectorExplorer';
import { Verdict } from './components/Verdict';
import { WireInspector } from './components/WireInspector';
import { Button } from './components/ui';

type Tab = 'workbench' | 'framing' | 'vectors' | 'spec';

const TABS: ReadonlyArray<{ id: Tab; label: string }> = [
  { id: 'workbench', label: 'Workbench' },
  { id: 'framing', label: "M' framing" },
  { id: 'vectors', label: `${VECTOR_SUMMARY.total} vectors` },
  { id: 'spec', label: 'Spec' },
];

const FIELDS = ['suite', 'mode', 'context', 'message', 'publicKey', 'signature'] as const;

function sameBytes(a: Uint8Array, b: Uint8Array) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function changedFields(a: Bundle, ref: Bundle | null): string[] {
  if (!ref) return [];
  return FIELDS.filter((f) => {
    const x = a[f];
    const y = ref[f];
    return typeof x === 'string' ? x !== y : !sameBytes(x, y as Uint8Array);
  }).map((f) => (f === 'publicKey' ? 'public key' : f));
}

export default function App() {
  const [tab, setTab] = useState<Tab>('workbench');
  const [bundle, setBundle] = useState<Bundle>(initialBundle);
  // What the current bundle is compared against: the last honest signature or the vector as published.
  const [reference, setReference] = useState<Bundle | null>(() => bundle);
  // The inputs the attack simulator signs and attacks.
  const [scenario, setScenario] = useState<Bundle>(() => bundle);

  const result = useMemo(() => verifyHybrid(bundle), [bundle]);
  const edited = useMemo(() => changedFields(bundle, reference), [bundle, reference]);
  const suite = getSuite(bundle.suite);

  const load = (b: Bundle, ref: Bundle | null, scen: Bundle = b) => {
    setBundle(b);
    setReference(ref);
    setScenario(scen);
  };

  const signCurrent = () => {
    if (!scenarioIsSignable(bundle.suite, bundle.mode, bundle.context)) return;
    const b = signDemoBundle(bundle.suite, bundle.mode as Mode, bundle.context, bundle.message);
    load(b, b);
  };

  const loadKat = () => {
    const b = signDemoBundle(README_KAT.suite, README_KAT.mode, utf8Bytes(README_KAT.context), utf8Bytes(README_KAT.message));
    load({ ...b, label: 'README known answer' }, b);
  };

  const loadVector = (id: string) => {
    const v = VECTORS.find((x) => x.id === id);
    if (!v) return;
    const b = decodeVector(v);
    load(b, b);
    setTab('workbench');
  };

  const openAttack = (b: Bundle) => {
    const honest = isSuiteId(scenario.suite) ? signDemoBundle(scenario.suite, scenario.mode as Mode, scenario.context, scenario.message) : null;
    setBundle(b);
    setReference(honest);
  };

  const flipBit = (buffer: 'signature' | 'publicKey', offset: number) => {
    setBundle((prev) => {
      if (!Number.isInteger(offset) || offset < 0 || offset >= prev[buffer].length) return prev;
      const bytes = Uint8Array.from(prev[buffer]);
      bytes[offset] ^= 0x01;
      return { ...prev, [buffer]: bytes };
    });
  };

  const restore = reference && edited.length > 0 ? () => setBundle(reference) : null;

  return (
    <div className="flex min-h-screen flex-col bg-[#090d16] text-slate-100">
      <header className="sticky top-0 z-30 border-b border-slate-800 bg-[#0b101b]/95 backdrop-blur-sm">
        <div className="mx-auto flex h-14 max-w-[1440px] items-center justify-between gap-6 px-4 sm:px-6">
          <div className="flex items-baseline gap-2">
            <h1 className="text-base font-bold tracking-tight">pqverify playground</h1>
            <span className="hidden font-mono text-[11px] text-slate-500 sm:inline">pqverify-v1</span>
          </div>
          <nav aria-label="Views" className="flex items-center gap-5 overflow-x-auto">
            {TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                aria-current={tab === t.id ? 'page' : undefined}
                onClick={() => setTab(t.id)}
                className={`cursor-pointer whitespace-nowrap border-b-2 py-4 text-sm font-medium transition-colors ${tab === t.id ? 'border-cyan-400 text-slate-100' : 'border-transparent text-slate-400 hover:text-slate-200'}`}
              >
                {t.label}
              </button>
            ))}
          </nav>
          <a
            href={LIBRARY_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="hidden shrink-0 items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium hover:bg-slate-700 md:inline-flex"
          >
            Library source <ExternalLink className="h-3.5 w-3.5 text-cyan-300" />
          </a>
        </div>
      </header>

      <div className="border-b border-slate-800/70 bg-slate-950/70">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs sm:px-6">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="font-semibold text-slate-100">{bundle.label}</span>
            <span className="font-mono text-cyan-300">{bundle.suite}</span>
            <span className="font-mono text-amber-300">{bundle.mode}</span>
            <span className="font-mono tabular-nums text-slate-400">
              pk {bundle.publicKey.length} B · sig {bundle.signature.length} B
            </span>
            <span className={`font-mono font-semibold ${result.valid ? 'text-emerald-400' : 'text-rose-400'}`}>{result.valid ? 'VALID' : `INVALID · ${result.error}`}</span>
          </div>
          {restore && (
            <Button onClick={restore}>
              <RotateCcw className="h-3 w-3" /> Undo edits
            </Button>
          )}
        </div>
      </div>

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6">
        {tab === 'workbench' && (
          <div className="grid items-start gap-6 lg:grid-cols-12">
            <div className="min-w-0 space-y-6 lg:col-span-8">
              <ScenarioEditor bundle={bundle} edited={edited} onChange={(patch) => setBundle((prev) => ({ ...prev, ...patch }))} onSign={signCurrent} />
              <WireInspector bundle={bundle} reference={reference} onFlipBit={flipBit} />
              <FramingInspector bundle={bundle} onLoadKat={loadKat} />
            </div>
            <div className="min-w-0 space-y-6 lg:col-span-4">
              <Verdict result={result} classicalName={suite?.classical.name ?? 'classical'} pqName={suite?.pq.name ?? 'ML-DSA'} />
              <AttackSimulator bundle={scenario} onOpen={openAttack} />
            </div>
          </div>
        )}
        {tab === 'framing' && <FramingInspector bundle={bundle} onLoadKat={loadKat} expanded />}
        {tab === 'vectors' && <VectorExplorer selectedId={bundle.vectorId} onSelect={loadVector} />}
        {tab === 'spec' && <SpecReference />}
      </main>

      <footer className="border-t border-slate-800 bg-[#0b101b]">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-4 text-[11px] text-slate-500 sm:px-6">
          <span>Runs entirely in your browser. No network requests, no accounts, no telemetry.</span>
          <span>Proof of concept, not formally audited · Apache-2.0</span>
        </div>
      </footer>
    </div>
  );
}
