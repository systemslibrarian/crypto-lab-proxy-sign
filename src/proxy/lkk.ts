/**
 * The Lee–Kim–Kim "strong" proxy signature (Schnorr-based, proxy-protected, with a signed warrant),
 * as reviewed in Wang–Bao–Zhou–Deng, ICISC 2003, section 3.1, and Dong–Liu–Chen (ePrint 2003/200).
 * The LKK paper itself (SCIS 2001) is not in the library; the equations below are the reviewers'.
 *
 *   original (xA, yA):  kA uniform, rA = g^kA, h = H(mw, rA), sA = kA + xA·h mod q   (a Schnorr
 *                       signature on the warrant mw), sent to the proxy with mw
 *   proxy (xB, yB):     checks g^sA = rA · yA^h; proxy key xP = sA + xB mod q
 *   verifier:           M ∈ mw, then ordinary Schnorr verification under yP = yB · rA · yA^h mod p
 *
 * The proxy's own secret xB is part of xP, so this looks proxy-protected. WBZD section 3.1 show it is
 * not: the original signer picks rA' = yB^-1 · g^c, and then xP' = c + xA·H(mw', rA') is a valid proxy
 * key for yB that the original knows (forgeProxyKey below).
 */
import { check, verdictOf, type Verdict } from '../group/checks';
import { G, gExp, hashToScalar, inSubgroup, isScalar, modInv, modPow, modQ, mulP, P, scalarFrom } from '../group/group';
import { sign, verify, type Signature } from '../group/schnorr';
import { enc } from '../group/bytes';
import { encodeWarrant, spaceChecks, type Warrant } from './warrant';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export interface LkkDelegation {
  readonly warrant: Warrant;
  readonly rA: bigint;
  readonly sA: bigint;
}
export interface LkkSignature {
  readonly warrant: Warrant;
  readonly rA: bigint;
  readonly sig: Signature;
}

/** h = H("lkk-warrant", mw, rA). */
export const warrantHash = (w: Warrant, rA: bigint): bigint => hashToScalar('lkk-warrant', encodeWarrant(w), rA);

export function delegate(xA: bigint, warrant: Warrant, random: RandomBytes = DEFAULT_BYTES): LkkDelegation {
  const kA = scalarFrom(random(64));
  const rA = gExp(kA);
  return { warrant, rA, sA: modQ(kA + xA * warrantHash(warrant, rA)) };
}

/** The proxy's check of the signed warrant. */
export function checkDelegation(yA: bigint, d: LkkDelegation): Verdict {
  const sOk = isScalar(d.sA);
  const rOk = inSubgroup(d.rA);
  return verdictOf([
    check('sA-canonical', sOk, 'sA is a canonical scalar, 0 ≤ sA < q'),
    check('rA-in-group', rOk, 'rA is an element of the order-q subgroup'),
    check('warrant-signature', sOk && rOk && modPow(G, d.sA) === mulP(d.rA, modPow(yA, warrantHash(d.warrant, d.rA))), 'g^sA = rA · yA^h: the original signed this warrant'),
  ]);
}

export const proxySecret = (sA: bigint, xB: bigint): bigint => modQ(sA + xB);

/** yP = yB · rA · yA^h mod p. */
export const proxyPublic = (yA: bigint, yB: bigint, w: Warrant, rA: bigint): bigint => mulP(mulP(yB, rA), modPow(yA, warrantHash(w, rA)));

export const proxySign = (xP: bigint, d: LkkDelegation, message: string, random: RandomBytes = DEFAULT_BYTES): LkkSignature => ({ warrant: d.warrant, rA: d.rA, sig: sign(xP, enc(message), random) });

export function verifyProxy(yA: bigint, yB: bigint, message: string, ps: LkkSignature, today: number): Verdict {
  const rOk = inSubgroup(ps.rA);
  const inner = verify(rOk ? proxyPublic(yA, yB, ps.warrant, ps.rA) : 0n, enc(message), ps.sig, 'the proxy key yB · rA · yA^h');
  return verdictOf([
    ...spaceChecks(ps.warrant, message, today),
    check('rA-in-group', rOk, 'rA is an element of the order-q subgroup'),
    ...inner.checks.filter((c) => c.key !== 'key-in-group'),
  ]);
}

/** WBZD 2003, section 3.1: the original signer's forged proxy key for the proxy yB, from a random c. */
export function forgeProxyKey(xA: bigint, yB: bigint, warrant: Warrant, c: bigint): { rA: bigint; xP: bigint } {
  const rA = mulP(modInv(yB, P), gExp(c));
  return { rA, xP: modQ(c + xA * warrantHash(warrant, rA)) };
}
