# pqverify playground

A browser-only playground for [pqverify](https://github.com/alphonshhhomenicmtu/pqverify): hybrid signatures that pair Ed25519 or secp256k1 with ML-DSA (FIPS 204), under the pqverify-v1 spec.

You can use it to:

- **Inspect M' byte by byte.** See the domain tag, suite id, mode byte, context and body that both halves sign, and the string ML-DSA signs internally (FIPS 204 Algorithm 2 for pure mode, Algorithm 4 for HashML-DSA). In prehash mode it shows SHA-512(M') next to SHA-512(message), the digest a buggy integration would pass by mistake. One click loads the known-answer test from the pqverify README and confirms it.
- **Run the 79 published vectors in your browser** (10 valid, 69 invalid), with each result checked against its expected `valid` flag and error code.
- **Attack a real signature.** The simulator signs your inputs with a demo key, then applies 21 mutations: forged halves, stripped framing, wrong FIPS 204 variant, S + L, high-S, small-order points, wrong lengths, suite and mode confusion, and more. Between them they reach all 12 pqverify error codes, and every result comes from the real verifier.
- **Edit any byte.** Change the suite, mode, context or message without re-signing, or click a byte in the wire inspector to flip a bit, and watch which verification stage fails.

## How it relates to pqverify

`src/pqverify/` is a TypeScript port of pqverify v0.1.0 (`encoding.js`, `suites.js`, `verify.js`, `sign.js`). It runs on the same pinned dependencies: `@noble/curves` 2.4.0, `@noble/hashes` 2.4.0 and `@noble/post-quantum` 0.7.1. `src/data/pqverify-v1.json` is a byte-for-byte copy of the library's `vectors/pqverify-v1.json`.

Three checks keep the port honest:

- The test suite runs every published vector through the port and requires the exact expected code.
- The demo signer uses the vector generator's seeds, so its signature over the vector payload must match the published `valid-pure` vectors byte for byte.
- When this repository is checked out inside the pqverify tree, a test compares the bundled vector file against the upstream copy.

## Privacy and network

The app makes no network requests: no fonts, no CDNs, no analytics, no API calls, no accounts. The production build sets this Content Security Policy in `index.html`:

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'
```

The dev server skips the policy because hot reload needs inline scripts and a websocket. `tests/offline.test.ts` builds the app and fails if the policy is missing, if any asset is loaded from another origin, or if the bundle contains `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource` or `sendBeacon`.

The vector file (about 1 MB of hex) is bundled into the JavaScript because the policy forbids fetching it. That is why the bundle is about 1.35 MB (290 kB gzipped).

## Develop

Requires Node.js 20.19 or newer.

```sh
npm ci
npm run dev          # http://localhost:3000
npx tsc --noEmit     # type check
npm test             # vitest: vectors, framing, error codes, attacks, UI smoke, offline build
npm run build        # static site in dist/, relative paths, deployable from any subfolder
```

## Layout

```
src/pqverify/     TypeScript port of the pqverify v0.1.0 verifier and deterministic signer
src/data/         pqverify-v1.json, the 79 published vectors (unchanged)
src/lib/          framing breakdown, attack catalogue, vector runner, error/stage tables
src/components/   React UI (workbench, wire inspector, framing inspector, attacks, vectors, spec)
tests/            vitest suites
```

## Status

This is a proof of concept. Neither pqverify nor this playground has been formally audited. The demo signer derives its keys from public, fixed seeds so the results are reproducible. Do not use it for real keys or real signatures.

## License

Apache-2.0. See [LICENSE](LICENSE).
