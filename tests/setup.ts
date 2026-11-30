// Under the jsdom environment the global Uint8Array and the one TextEncoder
// returns come from different realms, so `x instanceof Uint8Array` (which
// pqverify requires, by spec) is false for encoded text. Browsers have a single
// realm; re-wrap the encoder output so tests behave the same way.
if (typeof window !== 'undefined') {
  const Native = globalThis.TextEncoder;
  class SameRealmTextEncoder extends Native {
    encode(input?: string): Uint8Array<ArrayBuffer> {
      return Uint8Array.from(super.encode(input));
    }
  }
  globalThis.TextEncoder = SameRealmTextEncoder as typeof TextEncoder;
}
