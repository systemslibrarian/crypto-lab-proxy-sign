/**
 * The group: the prime-order subgroup of Z_p^* from RFC 5114 section 2.3 (2048-bit p, 256-bit q,
 * generator g of order q), with its Appendix A.3 test data as the known-answer check.
 *
 * Why a subgroup of Z_p^* and not Ed25519: Mambo–Usuda–Okamoto write the scheme in Z_p^*, and the
 * step the lab is about — a group element K used as an exponent, K^K — is literal here: the exponent
 * is the integer K reduced mod q. On a curve it would need an invented point-to-scalar map.
 * RFC 5114 groups are a teaching choice (they print test data); RFC 8247 section 2.4 says group 24,
 * this group, SHOULD NOT be used in IKEv2 because its generation cannot be verified. See docs/decisions.md.
 */
import vectors from './rfc5114-vectors.json';
import { bytesInt, concat, enc, intBytes, lp } from './bytes';
import { sha256Bytes } from './sha256';

export const P = BigInt(`0x${vectors.p}`);
export const Q = BigInt(`0x${vectors.q}`);
export const G = BigInt(`0x${vectors.g}`);
export const ELEMENT_BYTES = 256;
export const SCALAR_BYTES = 32;

const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;

/** b^e mod m, left-to-right with a 4-bit fixed window. e must be >= 0. */
export function modPow(b: bigint, e: bigint, m: bigint = P): bigint {
  if (e < 0n) throw new RangeError('negative exponent');
  const base = mod(b, m);
  const table = [1n, base];
  for (let i = 2; i < 16; i++) table.push((table[i - 1] * base) % m);
  let r = 1n;
  for (const ch of e.toString(16)) {
    r = (r * r) % m;
    r = (r * r) % m;
    r = (r * r) % m;
    r = (r * r) % m;
    const d = parseInt(ch, 16);
    if (d) r = (r * table[d]) % m;
  }
  return r;
}

/** Inverse mod m (m prime), by the extended Euclidean algorithm. */
export function modInv(a: bigint, m: bigint): bigint {
  let [r0, r1] = [mod(a, m), m];
  let [s0, s1] = [1n, 0n];
  while (r1 !== 0n) {
    const qt = r0 / r1;
    [r0, r1] = [r1, r0 - qt * r1];
    [s0, s1] = [s1, s0 - qt * s1];
  }
  if (r0 !== 1n) throw new RangeError('not invertible');
  return mod(s0, m);
}

export const modQ = (a: bigint): bigint => mod(a, Q);
export const mulP = (a: bigint, b: bigint): bigint => (a * b) % P;
export const gExp = (e: bigint): bigint => modPow(G, modQ(e));

/** Is Y an element of the order-q subgroup? 1 < Y < p and Y^q = 1 mod p (batch requirement 6). */
export const inSubgroup = (y: bigint): boolean => y > 1n && y < P && modPow(y, Q) === 1n;
export const isScalar = (s: bigint): boolean => s >= 0n && s < Q;

export const elementBytes = (y: bigint): Uint8Array => intBytes(y, ELEMENT_BYTES);
export const scalarBytes = (s: bigint): Uint8Array => intBytes(s, SCALAR_BYTES);

export type Field = Uint8Array | string | bigint;
/** A field for a hash input: strings as UTF-8, bigint as a 256-byte group element. */
const fieldBytes = (f: Field): Uint8Array => (typeof f === 'string' ? enc(f) : typeof f === 'bigint' ? elementBytes(f) : f);

export const DOMAIN = 'crypto-lab-proxy-sign/v1';

/**
 * Hash to a scalar: input = lp(DOMAIN) || lp(tag) || lp(field_1) || ... || lp(field_n);
 * d = SHA-256(0x00 || input) || SHA-256(0x01 || input), 512 bits; result = d mod q.
 * Reducing 512 bits mod a 256-bit q leaves a bias below 2^-255.
 */
export function hashToScalar(tag: string, ...fields: Field[]): bigint {
  const input = concat(lp(enc(DOMAIN)), lp(enc(tag)), ...fields.map((f) => lp(fieldBytes(f))));
  const d = concat(sha256Bytes(concat(Uint8Array.of(0), input)), sha256Bytes(concat(Uint8Array.of(1), input)));
  return bytesInt(d) % Q;
}

/** A uniform scalar in [1, q-1] from 64 random bytes: 1 + (bytes mod (q-1)). */
export function scalarFrom(bytes: Uint8Array): bigint {
  if (bytes.length !== 64) throw new RangeError('scalarFrom needs exactly 64 bytes');
  return 1n + (bytesInt(bytes) % (Q - 1n));
}
