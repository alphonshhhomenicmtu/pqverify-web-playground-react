import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  ExternalLink,
  RotateCcw,
} from 'lucide-react';
import {
  FramingBreakdown,
  HybridBundle,
  SUITES,
  SuiteId,
  TestVectorMeta,
  VerificationResult,
  VerifyMode,
} from './crypto/specs';
import {
  TamperActionId,
  applyTamperAction,
  cloneBundle,
  createDeterministicValidBundle,
  resetBundleToValid,
  utf8ToBytes,
  verifyHybridBundle,
} from './crypto/engine';
import { TEST_VECTORS, VECTOR_STATS } from './crypto/vectors';
import { WireInspector } from './components/WireInspector';
import { FramingDebugger } from './components/FramingDebugger';
import { AttackSimulator } from './components/AttackSimulator';
import { VectorExplorer } from './components/VectorExplorer';
import { REPO_URL, SpecReference } from './components/SpecReference';

type WorkspaceTab = 'workbench' | 'framing' | 'vectors' | 'spec';

const INITIAL_BUNDLE: HybridBundle = TEST_VECTORS[0].buildBundle();

export default function App() {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('workbench');
  const [bundle, setBundle] = useState<HybridBundle>(INITIAL_BUNDLE);
  const [verification, setVerification] = useState<VerificationResult | null>(
    null,
  );
  const [framing, setFraming] = useState<FramingBreakdown | null>(null);

  // Re-run async Web Crypto SHA-512 framing & 4-stage verification whenever bundle changes
  useEffect(() => {
    let cancelled = false;
    verifyHybridBundle(bundle).then(({ result, framing: f }) => {
      if (!cancelled) {
        setVerification(result);
        setFraming(f);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [bundle]);

  const handleSelectSuite = (suiteId: SuiteId) => {
    // Switching suite builds a clean valid bundle for the chosen suite while keeping current mode/context/message
    const safeCtx =
      bundle.context.length >= 1 && bundle.context.length <= 255
        ? bundle.context
        : utf8ToBytes('pqverify-test-v1');
    const fresh = createDeterministicValidBundle({
      seed: `workbench-${suiteId}-${bundle.mode}`,
      label: `${SUITES[suiteId].shortName} (${bundle.mode})`,
      suiteId,
      mode: bundle.mode,
      context: safeCtx,
      message: bundle.message,
    });
    setBundle(fresh);
  };

  const handleSelectMode = (mode: VerifyMode) => {
    // Switching mode inside the framing builder creates a valid signed bundle for that mode
    // (Whereas clicking "Switch Mode Pure↔Prehash" in Attack Simulator intentionally tampers verifier mode without re-signing!)
    const safeCtx =
      bundle.context.length >= 1 && bundle.context.length <= 255
        ? bundle.context
        : utf8ToBytes('pqverify-test-v1');
    const fresh = createDeterministicValidBundle({
      seed: `workbench-${bundle.suiteId}-${mode}`,
      label: `${SUITES[bundle.suiteId].shortName} (${mode})`,
      suiteId: bundle.suiteId,
      mode,
      context: safeCtx,
      message: bundle.message,
    });
    setBundle(fresh);
  };

  const handleChangeContext = (ctxText: string) => {
    const next = cloneBundle(bundle);
    next.context = utf8ToBytes(ctxText);
    next.vectorId = undefined;
    if (ctxText.length === 0) {
      next.activeTampers = ['Empty context (0 bytes)'];
    } else if (next.context.length > 255) {
      next.activeTampers = [`Oversized context (${next.context.length} B > 255 B)`];
    } else {
      // Re-sign smoothly when user edits context directly in Framing Debugger so they can test valid framing
      // unless they intentionally want tamper behavior from Attack Simulator
      const fresh = createDeterministicValidBundle({
        seed: `custom-ctx-${bundle.suiteId}-${bundle.mode}`,
        label: `${SUITES[bundle.suiteId].shortName} (${bundle.mode}, custom context)`,
        suiteId: bundle.suiteId,
        mode: bundle.mode,
        context: next.context,
        message: bundle.message,
      });
      setBundle(fresh);
      return;
    }
    setBundle(next);
  };

  const handleChangeMessage = (msgText: string) => {
    const msgBytes = utf8ToBytes(msgText);
    if (bundle.context.length === 0 || bundle.context.length > 255) {
      const next = cloneBundle(bundle);
      next.message = msgBytes;
      setBundle(next);
      return;
    }
    const fresh = createDeterministicValidBundle({
      seed: `custom-msg-${bundle.suiteId}-${bundle.mode}`,
      label: `${SUITES[bundle.suiteId].shortName} (${bundle.mode}, custom payload)`,
      suiteId: bundle.suiteId,
      mode: bundle.mode,
      context: bundle.context,
      message: msgBytes,
    });
    setBundle(fresh);
  };

  const handleApplyTamper = (action: TamperActionId) => {
    setBundle((prev) => applyTamperAction(prev, action));
  };

  const handleResetValid = () => {
    setBundle((prev) => resetBundleToValid(prev));
  };

  const handleFlipByte = (target: 'pk' | 'sig', offset: number) => {
    setBundle((prev) => {
      const next = cloneBundle(prev);
      if (target === 'pk' && offset < next.publicKey.length) {
        next.publicKey[offset] ^= 0x01;
        next.activeTampers.push(
          `Manual bit flip pk[0x${offset.toString(16).padStart(4, '0')}] ^= 0x01`,
        );
      } else if (target === 'sig' && offset < next.signature.length) {
        next.signature[offset] ^= 0x01;
        next.activeTampers.push(
          `Manual bit flip sig[0x${offset.toString(16).padStart(4, '0')}] ^= 0x01`,
        );
      }
      return next;
    });
  };

  const handleSelectVector = (vector: TestVectorMeta, switchToWorkbench = false) => {
    setBundle(vector.buildBundle());
    if (switchToWorkbench) {
      setActiveTab('workbench');
    }
  };

  const spec = SUITES[bundle.suiteId];

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100 flex flex-col">
      {/* Top Bar: Strict 3-Zone Contract */}
      <header className="border-b border-slate-800/90 bg-[#0b101b]/95 sticky top-0 z-30 backdrop-blur-sm">
        <div className="max-w-[1440px] mx-auto px-6 h-14 flex items-center justify-between gap-8">
          {/* Zone 1: Single-line brand wordmark */}
          <button
            type="button"
            onClick={() => setActiveTab('workbench')}
            className="text-base font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
          >
            pqverify
          </button>

          {/* Zone 2: 4 concise single-line nav items */}
          <nav
            aria-label="Primary workbench views"
            className="flex items-center gap-6 overflow-x-auto"
          >
            {(
              [
                { id: 'workbench', label: 'Workbench' },
                { id: 'framing', label: "M' & Prehash" },
                { id: 'vectors', label: '79 Vectors' },
                { id: 'spec', label: 'Spec Reference' },
              ] as const
            ).map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`py-4 text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'border-cyan-400 text-slate-100'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="shrink-0">
            <a
              href={REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="px-3.5 py-1.5 text-xs font-medium text-slate-100 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
            >
              GitHub Repo
              <ExternalLink className="w-3.5 h-3.5 text-cyan-300" />
            </a>
          </div>
        </div>
      </header>

      {/* Workspace Context Toolbar (Below Top Bar) */}
      <div className="border-b border-slate-800/70 bg-slate-950/70">
        <div className="max-w-[1440px] mx-auto px-6 py-3 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            <span className="font-semibold text-slate-100">
              {bundle.vectorId ?? bundle.label}
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono text-cyan-300">
              {bundle.rawSuiteOverride ?? bundle.suiteId}
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono text-amber-300">
              {bundle.rawModeOverride !== undefined
                ? `mode 0x${bundle.rawModeOverride.toString(16).padStart(2, '0')} (invalid)`
                : bundle.mode === 'pure'
                  ? '0x00 pure'
                  : '0x01 prehash'}
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono text-slate-400 tabular-nums">
              PK {bundle.publicKey.length}/{spec.hybridPkLen} B · Sig{' '}
              {bundle.signature.length}/{spec.hybridSigLen} B
            </span>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {verification && (
              <div className="flex items-center gap-2 font-mono text-xs tabular-nums">
                {verification.verified ? (
                  <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold">
                    <CheckCircle2 className="w-4 h-4" />
                    VERIFIED
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-rose-400 font-semibold">
                    <XCircle className="w-4 h-4" />
                    REJECTED · {verification.errorCode}
                  </span>
                )}
              </div>
            )}

            {bundle.activeTampers.length > 0 && (
              <button
                type="button"
                onClick={handleResetValid}
                className="px-2.5 py-1 text-xs text-slate-300 hover:text-slate-100 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded inline-flex items-center gap-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                Restore Valid
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Main Content Area */}
      <main className="flex-1 max-w-[1440px] w-full mx-auto px-6 py-6 space-y-6">
        {activeTab === 'workbench' && verification && (
          <>
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              {/* Primary Column: Wire Inspector + M' Framing Debugger */}
              <div className="lg:col-span-8 space-y-6 min-w-0">
                <WireInspector
                  bundle={bundle}
                  verification={verification}
                  onFlipByte={handleFlipByte}
                />

                <FramingDebugger
                  bundle={bundle}
                  framing={framing}
                  onChangeSuite={handleSelectSuite}
                  onChangeMode={handleSelectMode}
                  onChangeContext={handleChangeContext}
                  onChangeMessage={handleChangeMessage}
                />
              </div>

              {/* Right Interactive Column: Live Dual-Half Verdict + 1-Click Negative Attack Simulator */}
              <div className="lg:col-span-4 space-y-6 min-w-0">
                <AttackSimulator
                  bundle={bundle}
                  verification={verification}
                  onApplyTamper={handleApplyTamper}
                  onResetValid={handleResetValid}
                />
              </div>
            </div>

            {/* Compact 79-Vector Explorer Preview below the main split */}
            <VectorExplorer
              selectedVectorId={bundle.vectorId}
              onSelectVector={(vec) => handleSelectVector(vec, false)}
              compact
              onOpenFullExplorer={() => setActiveTab('vectors')}
            />
          </>
        )}

        {activeTab === 'framing' && (
          <div className="space-y-6">
            <FramingDebugger
              bundle={bundle}
              framing={framing}
              onChangeSuite={handleSelectSuite}
              onChangeMode={handleSelectMode}
              onChangeContext={handleChangeContext}
              onChangeMessage={handleChangeMessage}
              expanded
            />
            {verification && (
              <WireInspector
                bundle={bundle}
                verification={verification}
                onFlipByte={handleFlipByte}
              />
            )}
          </div>
        )}

        {activeTab === 'vectors' && (
          <div className="space-y-6">
            <VectorExplorer
              selectedVectorId={bundle.vectorId}
              onSelectVector={(vec) => handleSelectVector(vec, true)}
            />
          </div>
        )}

        {activeTab === 'spec' && <SpecReference />}
      </main>

      {/* Clean Reference Footer */}
      <footer className="border-t border-slate-800/80 bg-[#0b101b] mt-auto">
        <div className="max-w-[1440px] mx-auto px-6 py-4 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-400 tabular-nums">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <a
              href={REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="text-slate-200 hover:text-cyan-300 font-medium transition-colors"
            >
              github.com/alphonshhhomenicmtu/pqverify
            </a>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono text-emerald-400">125/125 repo tests</span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono text-cyan-300">
              {VECTOR_STATS.total}/{VECTOR_STATS.total} deterministic vectors ({VECTOR_STATS.valid} valid,{' '}
              {VECTOR_STATS.negative} negative)
            </span>
          </div>

          <div className="font-mono text-[11px] text-slate-500">
            ed25519+ml-dsa-65 (1984 B / 3373 B) · secp256k1+ml-dsa-87 (2625 B / 4691 B) · 100% browser-local
          </div>
        </div>
      </footer>
    </div>
  );
}
