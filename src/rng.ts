/** Randomness (batch requirement 3): the page draws bytes from crypto.getRandomValues; tests inject a seeded source. */
export type RandomBytes = (n: number) => Uint8Array;

/** crypto.getRandomValues, in chunks of at most 65536 bytes. */
export const cryptoBytes: RandomBytes = (n) => {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65536) crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65536)));
  return out;
};

/** The only source the UI uses. A unit test pins it to `cryptoBytes`. */
export const DEFAULT_BYTES: RandomBytes = cryptoBytes;
