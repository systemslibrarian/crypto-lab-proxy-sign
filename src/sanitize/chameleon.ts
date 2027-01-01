/**
 * Chameleon hashes in the RFC 5114 section 2.3 group.
 *
 * AdM — the key-exposure-free hash Ateniese–Chou–de Medeiros–Tsudik use (ESORICS 2005, section 4.3,
 * from Ateniese–de Medeiros, "On the key exposure problem in chameleon hashes", SCN 2004):
 *   public key y = g^x (x is the sanitizer's trapdoor); randomness (ρ, δ) in Z_q × Z_q
 *   e = H("adm-ch", m, ρ);  CH(m, ρ, δ) = ρ − (y^e · g^δ mod p) mod q
 *   collision for m' (needs x): k' uniform, ρ' = CH + (g^k' mod p) mod q, e' = H("adm-ch", m', ρ'),
 *   δ' = k' − e'·x mod q.  Then y^e' · g^δ' = g^k', so CH(m', ρ', δ') = CH.
 *
 * KR — Krawczyk–Rabin (NDSS 2000 / ePrint 1998/010), the hash ACdMT section 4.3 rule out:
 *   CH(m, r) = g^m · y^r mod p, with m = H("kr-ch", message) in Z_q
 *   collision (needs x): r' = r + (m − m')·x^-1 mod q
 *   and from any two openings of one value anyone recovers x = (m' − m) / (r − r') mod q.
 */
import { G, hashToScalar, inSubgroup, isScalar, modInv, modPow, modQ, mulP, Q, scalarBytes, scalarFrom } from '../group/group';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export interface AdmOpening {
  readonly rho: bigint;
  readonly delta: bigint;
}

export const admE = (m: Uint8Array, rho: bigint): bigint => hashToScalar('adm-ch', m, scalarBytes(rho));

export function admHash(y: bigint, m: Uint8Array, r: AdmOpening): bigint | null {
  if (!inSubgroup(y) || !isScalar(r.rho) || !isScalar(r.delta)) return null;
  return modQ(r.rho - (mulP(modPow(y, admE(m, r.rho)), modPow(G, r.delta)) % Q));
}

export function admRandom(random: RandomBytes = DEFAULT_BYTES): AdmOpening {
  return { rho: scalarFrom(random(64)), delta: scalarFrom(random(64)) };
}

/** The trapdoor holder's collision: an opening of the same value C for a new message. */
export function admCollide(x: bigint, C: bigint, m2: Uint8Array, random: RandomBytes = DEFAULT_BYTES): AdmOpening {
  const k2 = scalarFrom(random(64));
  const rho = modQ(C + (modPow(G, k2) % Q));
  return { rho, delta: modQ(k2 - admE(m2, rho) * x) };
}

export const krM = (m: Uint8Array): bigint => hashToScalar('kr-ch', m);
export const krHash = (y: bigint, m: Uint8Array, r: bigint): bigint => mulP(modPow(G, krM(m)), modPow(y, modQ(r)));
export const krCollide = (x: bigint, m: Uint8Array, r: bigint, m2: Uint8Array): bigint => modQ(r + (krM(m) - krM(m2)) * modInv(x, Q));
/** Key exposure: two openings of one KR value give the trapdoor. */
export const krExtract = (m: Uint8Array, r: bigint, m2: Uint8Array, r2: bigint): bigint => modQ((krM(m2) - krM(m)) * modInv(modQ(r - r2), Q));

