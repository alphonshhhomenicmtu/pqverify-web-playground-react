import React from 'react';
import { ExternalLink, CheckCircle2, Shield, FileCode2 } from 'lucide-react';
import { SUITE_LIST } from '../crypto/specs';

export const REPO_URL = 'https://github.com/alphonshhhomenicmtu/pqverify';

const ERROR_REFERENCE = [
  {
    code: 'ERR_EMPTY_CONTEXT',
    stage: 'Stage 1 (Framing)',
    cause: 'Context length is 0 bytes. pqverify v1 requires 1–255 B context.',
  },
  {
    code: 'ERR_CONTEXT_TOO_LONG',
    stage: 'Stage 1 (Framing)',
    cause: 'Context exceeds 255-byte ceiling imposed by u8(len(context)) and FIPS 204.',
  },
  {
    code: 'ERR_UNKNOWN_SUITE / ERR_INVALID_MODE',
    stage: 'Stage 1 (Framing)',
    cause: 'Unrecognized out-of-band suite ID or mode byte outside {0x00, 0x01}.',
  },
  {
    code: 'ERR_PK_TRUNCATED / ERR_PK_TRAILING_BYTES',
    stage: 'Stage 2 (Wire Length)',
    cause: 'Hybrid public key length != 1984 B (ed25519+ml-dsa-65) or 2625 B (secp256k1+ml-dsa-87).',
  },
  {
    code: 'ERR_SIG_TRUNCATED / ERR_SIG_TRAILING_BYTES',
    stage: 'Stage 2 (Wire Length)',
    cause: 'Hybrid signature length != 3373 B (ed25519+ml-dsa-65) or 4691 B (secp256k1+ml-dsa-87).',
  },
  {
    code: 'ERR_ED25519_NON_CANONICAL_R / _S / _SMALL_ORDER_KEY',
    stage: 'Stage 3 (Classical)',
    cause: 'Strict RFC 8032 check rejected y >= 2^255-19, S >= L, or cofactor torsion public key.',
  },
  {
    code: 'ERR_SECP256K1_HIGH_S / _INVALID_PUBKEY',
    stage: 'Stage 3 (Classical)',
    cause: 'Malleable high-S (s > n/2) or non-compressed SEC1 prefix (not 0x02/0x03).',
  },
  {
    code: 'ERR_PQ_PURE_MLDSA_IN_PREHASH / _HASHMLDSA_IN_PURE',
    stage: 'Stage 4 (ML-DSA)',
    cause: 'Mode/FIPS 204 domain mismatch (0x00 pure vs 0x01 HashML-DSA).',
  },
  {
    code: 'ERR_PQ_PREHASH_RAW_DIGEST',
    stage: 'Stage 4 (ML-DSA)',
    cause: "HashML-DSA received SHA-512(message) instead of SHA-512(M'), skipping M' domain binding.",
  },
];

export const SpecReference: React.FC = () => {
  return (
    <div className="space-y-6">
      {/* Verification Summary & Repo Card */}
      <section className="bg-slate-900/75 border border-slate-800 rounded-lg p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5 max-w-2xl">
            <h2 className="text-lg font-semibold text-slate-100">
              pqverify v1 Specification &amp; Verification Summary
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Deterministic hybrid post-quantum signature specification pairing classical elliptic-curve
              signatures with FIPS 204 ML-DSA using fixed-length concatenation, zero length prefixes,
              out-of-band suite binding, and strict AND-combinator verification over identical framed{' '}
              <span className="font-mono text-slate-200">M′</span>.
            </p>
          </div>

          <a
            href={REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="px-4 py-2 text-xs font-medium text-slate-100 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md inline-flex items-center gap-2 transition-colors whitespace-nowrap shrink-0"
          >
            <ExternalLink className="w-3.5 h-3.5 text-cyan-300" />
            github.com/alphonshhhomenicmtu/pqverify
          </a>
        </div>

        {/* Quantitative Proof Strip */}
        <div className="mt-5 pt-5 border-t border-slate-800 grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="space-y-1">
            <div className="text-xs text-slate-400">Repository Test Suite</div>
            <div className="text-xl font-semibold font-mono text-emerald-400 tabular-nums inline-flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4" />
              125 / 125 Passing
            </div>
            <div className="text-xs text-slate-500">
              Unit, framing, malleability &amp; CLI checks
            </div>
          </div>

          <div className="space-y-1">
            <div className="text-xs text-slate-400">Deterministic FIPS 204 Vectors</div>
            <div className="text-xl font-semibold font-mono text-cyan-300 tabular-nums inline-flex items-center gap-2">
              <Shield className="w-4 h-4" />
              79 / 79 Verified
            </div>
            <div className="text-xs text-slate-500">
              10 valid · 69 negative in vectors/pqverify-v1.json
            </div>
          </div>

          <div className="space-y-1">
            <div className="text-xs text-slate-400">Runtime Isolation</div>
            <div className="text-xl font-semibold font-mono text-indigo-300 tabular-nums inline-flex items-center gap-2">
              <FileCode2 className="w-4 h-4" />
              100% Browser-Local
            </div>
            <div className="text-xs text-slate-500">
              Web Crypto SHA-512 · Zero external API calls
            </div>
          </div>
        </div>
      </section>

      {/* Suite Byte Lengths Table */}
      <section className="bg-slate-900/75 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h3 className="text-base font-semibold text-slate-100">
            v1 Suite Wire Format Byte Table
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Exact fixed lengths with zero length prefixes: <span className="font-mono text-slate-300">hybrid_pk = classical_pk || pq_pk</span> and <span className="font-mono text-slate-300">hybrid_sig = classical_sig || pq_sig</span>
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/70 text-[11px] text-slate-400">
                <th className="py-3 pl-5 pr-3">Suite ID</th>
                <th className="py-3 px-3">Classical Half</th>
                <th className="py-3 px-3">PQ Half (FIPS 204)</th>
                <th className="py-3 px-3 text-right">Public Key (B)</th>
                <th className="py-3 pl-3 pr-5 text-right">Signature (B)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {SUITE_LIST.map((s) => (
                <tr key={s.id} className="hover:bg-slate-800/35">
                  <td className="py-3.5 pl-5 pr-3 font-mono text-cyan-300 font-medium whitespace-nowrap">
                    {s.id}
                  </td>
                  <td className="py-3.5 px-3">
                    <div className="text-slate-100 font-medium">{s.classicalName}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{s.classicalSpec}</div>
                  </td>
                  <td className="py-3.5 px-3">
                    <div className="text-slate-100 font-medium">{s.pqName}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{s.pqSpec}</div>
                  </td>
                  <td className="py-3.5 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                    <div className="text-slate-100 font-semibold">
                      {s.hybridPkLen.toLocaleString()} B
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {s.classicalPkLen} + {s.pqPkLen}
                    </div>
                  </td>
                  <td className="py-3.5 pl-3 pr-5 text-right font-mono tabular-nums whitespace-nowrap">
                    <div className="text-slate-100 font-semibold">
                      {s.hybridSigLen.toLocaleString()} B
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {s.classicalSigLen} + {s.pqSigLen}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Framing & Error Code Reference */}
      <section className="bg-slate-900/75 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h3 className="text-base font-semibold text-slate-100">
            Rejection Stages &amp; Named Error Codes
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Verifier executes deterministic fail-closed validation across all four stages
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/70 text-[11px] text-slate-400">
                <th className="py-2.5 pl-5 pr-3">Error Code</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Rejection Stage</th>
                <th className="py-2.5 pl-3 pr-5">Condition</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {ERROR_REFERENCE.map((row) => (
                <tr key={row.code} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pl-5 pr-3 font-mono text-rose-300 whitespace-nowrap">
                    {row.code}
                  </td>
                  <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                    {row.stage}
                  </td>
                  <td className="py-2.5 pl-3 pr-5 text-slate-400">{row.cause}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
