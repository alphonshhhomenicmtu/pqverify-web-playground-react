import { ERROR_CODES } from '../pqverify/verify';
import { SUITES, SUITE_IDS } from '../pqverify/suites';
import { ERROR_INFO, STAGES } from '../lib/errors';
import { Panel } from './ui';

export const LIBRARY_URL = 'https://github.com/alphonshhhomenicmtu/pqverify';

const CLASSICAL_DESC: Record<string, string> = {
  ed25519: 'Ed25519 (RFC 8032), pure Ed25519 over M\'. Cofactorless, no ZIP-215 relaxations.',
  secp256k1: "ECDSA secp256k1 over SHA-256(M'), 64-byte r || s, RFC 6979 nonces, low-S only.",
};

const M_PRIME = `M' = "PQVERIFY-V1" || 0x00
     || u8(len(suite_id)) || suite_id        suite id as UTF-8
     || u8(mode)                             0x00 = pure, 0x01 = prehash
     || u8(len(context)) || context          1..255 bytes, required
     || body

body = message              if mode = pure
body = SHA-512(message)     if mode = prehash`;

export function SpecReference() {
  return (
    <div className="space-y-6">
      <Panel id="status" title="About this playground">
        <div className="space-y-2 text-xs leading-relaxed text-slate-300">
          <p>
            Everything here runs in your browser. The verifier is a TypeScript port of{' '}
            <a className="text-cyan-300 underline-offset-2 hover:underline" href={LIBRARY_URL} target="_blank" rel="noopener noreferrer">
              pqverify
            </a>{' '}
            v0.1.0 on the same pinned @noble libraries, and the vector table is the published vector file, bundled unchanged. The page makes no network requests: the production build ships a
            Content Security Policy with <code className="font-mono text-slate-200">connect-src 'none'</code>.
          </p>
          <p className="text-amber-200">
            Status: proof of concept. pqverify and this playground have not been formally audited. The demo signer derives keys from public seeds; never use it for real keys.
          </p>
        </div>
      </Panel>

      <Panel id="suites" title="Suites">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-left text-xs">
            <thead className="text-[11px] uppercase tracking-wide text-slate-500">
              <tr>
                <th className="py-1.5 pr-3 font-medium">Suite id</th>
                <th className="py-1.5 pr-3 font-medium">Classical</th>
                <th className="py-1.5 pr-3 font-medium">Post-quantum</th>
                <th className="py-1.5 pr-3 font-medium">Public key</th>
                <th className="py-1.5 font-medium">Signature</th>
              </tr>
            </thead>
            <tbody>
              {SUITE_IDS.map((id) => {
                const s = SUITES[id];
                return (
                  <tr key={id} className="border-t border-slate-800 align-top">
                    <td className="py-2 pr-3 font-mono text-cyan-200">{id}</td>
                    <td className="py-2 pr-3 text-slate-300">{CLASSICAL_DESC[s.classical.name]}</td>
                    <td className="py-2 pr-3 text-slate-300">{s.pq.name.toUpperCase()} (FIPS 204). Pure: ML-DSA. Prehash: HashML-DSA with SHA-512.</td>
                    <td className="py-2 pr-3 font-mono tabular-nums text-slate-300">
                      {s.classical.publicKeyLength} + {s.pq.publicKeyLength} = {s.publicKeyLength} B
                    </td>
                    <td className="py-2 font-mono tabular-nums text-slate-300">
                      {s.classical.signatureLength} + {s.pq.signatureLength} = {s.signatureLength} B
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-[11px] text-slate-500">hybrid_public_key = classical_pk || pq_pk, hybrid_signature = classical_sig || pq_sig. No length prefix and no algorithm identifier inside the blobs.</p>
      </Panel>

      <Panel id="signed-message" title="Signed message">
        <pre className="overflow-x-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-5 text-slate-300">{M_PRIME}</pre>
        <p className="mt-3 text-xs text-slate-400">
          Both halves sign M'. In prehash mode the PQ half is HashML-DSA over M', so the message is hashed twice: once into the body of M', and again by HashML-DSA over all of M'.
        </p>
      </Panel>

      <Panel id="order" title="Verification order">
        <ol className="list-decimal space-y-1.5 pl-5 text-xs text-slate-300">
          {STAGES.map((s) => (
            <li key={s.id}>
              <span className="font-medium text-slate-200">{s.title}.</span> {s.detail}
            </li>
          ))}
        </ol>
        <p className="mt-3 text-[11px] text-slate-500">The first failing check sets the code. Any exception, from a backend or from the verifier itself, is reported as E_INTERNAL; verifyHybrid never throws.</p>
      </Panel>

      <Panel id="codes" title={`Error codes (${ERROR_CODES.length})`}>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px] text-left text-xs">
            <thead className="text-[11px] uppercase tracking-wide text-slate-500">
              <tr>
                <th className="py-1.5 pr-3 font-medium">Code</th>
                <th className="py-1.5 pr-3 font-medium">Stage</th>
                <th className="py-1.5 font-medium">Meaning</th>
              </tr>
            </thead>
            <tbody>
              {ERROR_CODES.map((c) => (
                <tr key={c} className="border-t border-slate-800 align-top">
                  <td className="py-2 pr-3 font-mono text-rose-200">{c}</td>
                  <td className="py-2 pr-3 text-slate-400">{STAGES.find((s) => s.id === ERROR_INFO[c].stage)!.step}</td>
                  <td className="py-2 text-slate-300">{ERROR_INFO[c].meaning}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel id="strict" title="Strict encoding rules">
        <div className="grid gap-4 text-xs text-slate-300 md:grid-cols-2">
          <ul className="list-disc space-y-1 pl-5">
            <li className="list-none -ml-5 font-medium text-slate-200">Ed25519</li>
            <li>Public key y must be canonical (y &lt; p) and not a small-order point.</li>
            <li>Signature R must be canonical, on the curve, and not of small order (stricter than RFC 8032, like libsodium).</li>
            <li>S must be fully reduced (S &lt; L). S + L is refused.</li>
            <li>R and S are checked before the equation, so a bad R is E_CLASSICAL_SIG_ENCODING, never E_CLASSICAL_INVALID.</li>
            <li>Verification checks the strict cofactorless equation ([S]B == R + [k]A) with no ZIP-215 relaxations, rejecting torsion-perturbed R + T and A + T signatures.</li>
          </ul>
          <ul className="list-disc space-y-1 pl-5">
            <li className="list-none -ml-5 font-medium text-slate-200">secp256k1</li>
            <li>Public key must be 33-byte compressed SEC1 (0x02 or 0x03) on the curve. Uncompressed keys are refused.</li>
            <li>1 &lt;= r &lt; n and 1 &lt;= s &lt;= n/2. High-S is refused, which removes (r, n - s) malleability.</li>
            <li className="list-none -ml-5 pt-2 font-medium text-slate-200">ML-DSA</li>
            <li>Keys and signatures must have the exact FIPS 204 length. Malformed hint encodings fail verification.</li>
          </ul>
        </div>
      </Panel>
    </div>
  );
}
