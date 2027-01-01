/**
 * Byte helpers and the one encoding every hash input in this lab uses.
 *
 * Exact encodings (batch requirement 4):
 *   - a group element (an integer 1 < Y < p) is 256 bytes, big-endian, fixed length;
 *   - a scalar (an integer 0 <= s < q) is 32 bytes, big-endian, fixed length;
 *   - a string is its UTF-8 bytes;
 *   - lp(x) = 4-byte big-endian length of x, then x. Every field of every hash input is
 *     length-prefixed this way, so no two different field lists share an encoding.
 */
const utf8 = new TextEncoder();

export const enc = (s: string): Uint8Array => utf8.encode(s);

export const hexOf = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export function fromHex(s: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw new TypeError('Not lowercase hex with an even number of digits.');
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export const u32be = (n: number): Uint8Array => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);

/** Length-prefixed field: 4-byte big-endian length, then the bytes. */
export const lp = (x: Uint8Array): Uint8Array => concat(u32be(x.length), x);

/** A non-negative integer as exactly `len` big-endian bytes (throws if it does not fit). */
export function intBytes(x: bigint, len: number): Uint8Array {
  if (x < 0n) throw new RangeError('negative integer');
  const out = new Uint8Array(len);
  let v = x;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new RangeError(`integer does not fit in ${len} bytes`);
  return out;
}

export const bytesInt = (b: Uint8Array): bigint => (b.length === 0 ? 0n : BigInt(`0x${hexOf(b)}`));
