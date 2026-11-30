import { useEffect, useState } from 'react';
import { PenLine } from 'lucide-react';
import { bytesToHex, hexToBytes, utf8Bytes } from '../pqverify/encoding';
import { SUITE_IDS } from '../pqverify/suites';
import { scenarioIsSignable } from '../lib/attacks';
import type { Bundle } from '../lib/bundle';
import { Button, Panel, isPrintable } from './ui';

const UNKNOWN_SUITE = 'pqverify-v1/ed25519+ml-dsa-44';
const MODES = ['pure', 'prehash', 'hashed'] as const;

function ByteField({ label, value, onChange, multiline }: { label: string; value: Uint8Array; onChange: (b: Uint8Array) => void; multiline?: boolean }) {
  const [asHex, setAsHex] = useState(() => !isPrintable(value));
  const [text, setText] = useState(() => (asHex ? bytesToHex(value) : new TextDecoder().decode(value)));
  const [error, setError] = useState<string | null>(null);

  // Follow external changes (loading a vector, an attack, or re-signing).
  useEffect(() => {
    const current = asHex ? safeHex(text) : utf8Bytes(text);
    if (current && current.length === value.length && current.every((b, i) => b === value[i])) return;
    const hex = !isPrintable(value);
    setAsHex(hex);
    setText(hex ? bytesToHex(value) : new TextDecoder().decode(value));
    setError(null);
  }, [value]);

  const commit = (next: string, hex: boolean) => {
    setText(next);
    if (!hex) {
      setError(null);
      onChange(utf8Bytes(next));
      return;
    }
    const bytes = safeHex(next);
    if (!bytes) setError('Hex must have an even number of 0-9 a-f digits.');
    else {
      setError(null);
      onChange(bytes);
    }
  };

  const toggle = () => {
    const nextHex = !asHex;
    if (!nextHex && !isPrintable(value)) return;
    setAsHex(nextHex);
    setText(nextHex ? bytesToHex(value) : new TextDecoder().decode(value));
    setError(null);
  };

  const id = `field-${label.toLowerCase().replace(/\W+/g, '-')}`;
  const common = {
    id,
    value: text,
    spellCheck: false,
    onChange: (e: { target: { value: string } }) => commit(e.target.value, asHex),
    className: 'w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none',
  };
  return (
    <div>
      <div className="mb-1 flex items-center justify-between">
        <label htmlFor={id} className="text-xs font-medium text-slate-300">
          {label} <span className="font-mono text-slate-500">({value.length} B)</span>
        </label>
        <button
          type="button"
          onClick={toggle}
          disabled={asHex && !isPrintable(value)}
          className="cursor-pointer text-[11px] text-cyan-300 hover:text-cyan-200 disabled:cursor-not-allowed disabled:text-slate-600"
        >
          {asHex ? 'edit as text' : 'edit as hex'}
        </button>
      </div>
      {multiline ? <textarea rows={3} {...common} /> : <input type="text" {...common} />}
      {error && <p className="mt-1 text-[11px] text-amber-300">{error}</p>}
    </div>
  );
}

function safeHex(s: string): Uint8Array | null {
  const clean = s.replace(/\s+/g, '').toLowerCase();
  try {
    return hexToBytes(clean);
  } catch {
    return null;
  }
}

export function ScenarioEditor({ bundle, edited, onChange, onSign }: { bundle: Bundle; edited: string[]; onChange: (patch: Partial<Bundle>) => void; onSign: () => void }) {
  const signable = scenarioIsSignable(bundle.suite, bundle.mode, bundle.context);
  const suiteOptions = SUITE_IDS.includes(bundle.suite as never) || bundle.suite === UNKNOWN_SUITE ? [...SUITE_IDS, UNKNOWN_SUITE] : [...SUITE_IDS, UNKNOWN_SUITE, bundle.suite];
  return (
    <Panel
      id="scenario"
      title="Verifier inputs"
      subtitle="Edit any field and the verifier re-runs. Editing does not re-sign, so you see exactly what a changed field does to an existing signature."
      actions={
        <Button variant="primary" onClick={onSign} disabled={!signable} title={signable ? undefined : 'Pick a known suite, pure or prehash, and a 1 to 255 byte context to sign.'}>
          <PenLine className="h-3.5 w-3.5" /> Sign with demo key
        </Button>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="suite" className="mb-1 block text-xs font-medium text-slate-300">
            Suite id (out of band)
          </label>
          <select
            id="suite"
            value={bundle.suite}
            onChange={(e) => onChange({ suite: e.target.value })}
            className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
          >
            {suiteOptions.map((s) => (
              <option key={s} value={s}>
                {s}
                {s === UNKNOWN_SUITE ? ' (not in spec)' : ''}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="mode" className="mb-1 block text-xs font-medium text-slate-300">
            Mode
          </label>
          <select
            id="mode"
            value={bundle.mode}
            onChange={(e) => onChange({ mode: e.target.value })}
            className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
          >
            {[...new Set([...MODES, bundle.mode])].map((m) => (
              <option key={m} value={m}>
                {m}
                {m === 'pure' ? ' (0x00)' : m === 'prehash' ? ' (0x01, SHA-512)' : ' (not in spec)'}
              </option>
            ))}
          </select>
        </div>
        <ByteField label="Context" value={bundle.context} onChange={(context) => onChange({ context })} />
        <ByteField label="Message" value={bundle.message} onChange={(message) => onChange({ message })} multiline />
      </div>
      {edited.length > 0 && (
        <p className="mt-4 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          Changed since the signature was made: {edited.join(', ')}. Use <span className="font-semibold">Sign with demo key</span> to produce a fresh signature over the current inputs.
        </p>
      )}
    </Panel>
  );
}
