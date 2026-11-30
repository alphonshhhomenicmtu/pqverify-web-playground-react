import type { ReactNode } from 'react';
import { bytesToHex } from '../pqverify/encoding';

export function Panel({ title, subtitle, actions, children, id }: { title: string; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; id?: string }) {
  return (
    <section aria-labelledby={id ? `${id}-title` : undefined} className="rounded-lg border border-slate-800 bg-slate-900/70">
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 px-5 py-3">
        <div className="min-w-0">
          <h2 id={id ? `${id}-title` : undefined} className="text-sm font-semibold text-slate-100">
            {title}
          </h2>
          {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </header>
      <div className="p-5">{children}</div>
    </section>
  );
}

export function Button({ children, onClick, variant = 'secondary', disabled, title }: { children: ReactNode; onClick?: () => void; variant?: 'primary' | 'secondary'; disabled?: boolean; title?: string }) {
  const tone =
    variant === 'primary'
      ? 'bg-cyan-500/15 text-cyan-200 border-cyan-500/40 hover:bg-cyan-500/25'
      : 'bg-slate-800 text-slate-200 border-slate-700 hover:bg-slate-700';
  return (
    <button
      type="button"
      title={title}
      disabled={disabled}
      onClick={onClick}
      className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${tone}`}
    >
      {children}
    </button>
  );
}

export function CodeBadge({ code }: { code: string | null }) {
  if (code === null) return <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">valid</span>;
  return <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-[11px] text-rose-300">{code}</span>;
}

/** Hex preview that shortens long byte strings in the middle. */
export function shortHex(bytes: Uint8Array, max = 48): string {
  if (bytes.length <= max) return bytesToHex(bytes);
  const half = Math.floor(max / 2);
  return `${bytesToHex(bytes.subarray(0, half))}…${bytesToHex(bytes.subarray(bytes.length - half))}`;
}

const PRINTABLE = /^[\x20-\x7e\n\t]*$/;

/** Show bytes as text when they are printable ASCII, else as hex. */
export function isPrintable(bytes: Uint8Array): boolean {
  try {
    return PRINTABLE.test(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    return false;
  }
}
