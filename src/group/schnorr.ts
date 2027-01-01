/**
 * Schnorr signatures in the RFC 5114 section 2.3 group (Schnorr, J. Cryptology 1991), in the
 * commitment form Boldyreva–Palacio–Warinschi use (section 6.1): the signature is (R, s).
 *
 *   keygen:  x uniform in [1, q-1], Y = g^x
 *   sign:    k uniform in [1, q-1], R = g^k, e = H("schnorr", Y, R, M), s = k + e*x mod q
 *   verify:  Y and R in the subgroup, 0 <= s < q, and g^s == R * Y^e mod p
 *
 * The challenge binds the public key Y (key-prefixed, as in EdDSA); BPW's section 6.1 hash takes
 * M || R only. Encodings: Y and R as 256-byte elements, M as raw bytes, all length-prefixed (bytes.ts).
 */
import { check, verdictOf, type Verdict } from './checks';
import { G, gExp, hashToScalar, inSubgroup, isScalar, modPow, modQ, mulP, scalarFrom } from './group';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export interface KeyPair {
  readonly x: bigint;
  readonly y: bigint;
}
export interface Signature {
  readonly R: bigint;
  readonly s: bigint;
}

export function keygen(random: RandomBytes = DEFAULT_BYTES): KeyPair {
  const x = scalarFrom(random(64));
  return { x, y: gExp(x) };
}

/** The challenge e = H("schnorr", Y, R, M). */
export const challenge = (y: bigint, R: bigint, message: Uint8Array): bigint => hashToScalar('schnorr', y, R, message);

/** Sign with secret x; Y = g^x is recomputed so the challenge binds the key actually used. */
export function sign(x: bigint, message: Uint8Array, random: RandomBytes = DEFAULT_BYTES): Signature {
  const k = scalarFrom(random(64));
  return signWithNonce(x, message, k);
}

/** Deterministic core, exposed for known-answer tests only through sign()'s callers and the KAT file. */
export function signWithNonce(x: bigint, message: Uint8Array, k: bigint): Signature {
  const y = gExp(x);
  const R = gExp(k);
  const e = challenge(y, R, message);
  return { R, s: modQ(k + e * x) };
}

/** Verify (R, s) on `message` under Y, reporting each check separately. */
export function verify(y: bigint, message: Uint8Array, sig: Signature, label = 'the signer’s key'): Verdict {
  const keyOk = inSubgroup(y);
  const rOk = inSubgroup(sig.R);
  const sOk = isScalar(sig.s);
  const rows = [
    check('key-in-group', keyOk, `${label} is an element of the order-q subgroup`),
    check('r-in-group', rOk, 'the commitment R is an element of the order-q subgroup'),
    check('s-canonical', sOk, 's is a canonical scalar, 0 ≤ s < q'),
  ];
  const eqOk = keyOk && rOk && sOk && modPow(G, sig.s) === mulP(sig.R, modPow(y, challenge(y, sig.R, message)));
  rows.push(check('equation', eqOk, `g^s = R · Y^e under ${label}`));
  return verdictOf(rows);
}
