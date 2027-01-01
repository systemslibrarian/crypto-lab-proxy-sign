/**
 * Mambo–Usuda–Okamoto partial delegation (ACM CCS 1996, section 3.1, "Basic Protocol"), proxy-unprotected.
 *
 * The paper works in Z_p^* with exponents mod p-1; here the group is the order-q subgroup of RFC 5114
 * section 2.3 and exponents are mod q (the form Wang–Bao–Zhou–Deng, ICISC 2003, section 2.1, use):
 *
 *   original (x, y = g^x):  k uniform, K = g^k,  σ = x + k·enc(K) mod q          (Step 1)
 *   proxy checks:           g^σ = y · K^enc(K) mod p                           (Step 3, congruence (1))
 *   proxy signs M:          an ordinary Schnorr signature with secret σ       (Step 4)
 *   verifier:               y' = y · K^enc(K) mod p, then ordinary verification under y'   (Step 5)
 *
 * enc(K) — the encoding-to-scalar map — is the integer K reduced mod q: the exponent K of the paper's
 * K^K, read in the exponent group.
 */
import { check, verdictOf, type Verdict } from '../group/checks';
import { encodeElementScalar } from './encode';
import { G, gExp, inSubgroup, isScalar, modPow, modQ, mulP, scalarFrom } from '../group/group';
import { sign, verify, type Signature } from '../group/schnorr';
import { enc } from '../group/bytes';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

/** What the original signer hands the proxy over a secure channel (Step 2). */
export interface MuoProxy {
  readonly sigma: bigint;
  readonly K: bigint;
}
/** A proxy signature: the message, an ordinary Schnorr signature, and K (Step 4). */
export interface MuoSignature {
  readonly K: bigint;
  readonly sig: Signature;
}

/** Step 1, given the original's secret x and its fresh k. */
export function proxyKey(x: bigint, k: bigint): MuoProxy {
  const K = gExp(k);
  return { sigma: modQ(x + k * encodeElementScalar(K)), K };
}

export function delegate(x: bigint, random: RandomBytes = DEFAULT_BYTES): MuoProxy & { readonly k: bigint } {
  const k = scalarFrom(random(64));
  return { ...proxyKey(x, k), k };
}

/** y' = y · K^enc(K) mod p: the public key proxy signatures verify under (Step 5). */
export const proxyPublic = (y: bigint, K: bigint): bigint => mulP(y, modPow(K, encodeElementScalar(K)));

/** Step 3: the proxy's check of (σ, K) — canonical σ, K in the subgroup, congruence (1). */
export function checkProxy(y: bigint, p: MuoProxy): Verdict {
  const sOk = isScalar(p.sigma);
  const kOk = inSubgroup(p.K);
  return verdictOf([
    check('sigma-canonical', sOk, 'σ is a canonical scalar, 0 ≤ σ < q'),
    check('K-in-group', kOk, 'K is an element of the order-q subgroup'),
    check('congruence', sOk && kOk && modPow(G, p.sigma) === proxyPublic(y, p.K), 'g^σ = y · K^K mod p (congruence (1))'),
  ]);
}

export const proxySign = (sigma: bigint, K: bigint, message: string, random: RandomBytes = DEFAULT_BYTES): MuoSignature => ({ K, sig: sign(sigma, enc(message), random) });

/** Step 5: verify under the original's y. The proxy's identity appears nowhere. */
export function verifyProxy(y: bigint, message: string, ps: MuoSignature): Verdict {
  const kOk = inSubgroup(ps.K);
  const inner = verify(kOk ? proxyPublic(y, ps.K) : 0n, enc(message), ps.sig, 'the proxy key y · K^K');
  return verdictOf([check('K-in-group', kOk, 'K is an element of the order-q subgroup'), ...inner.checks.filter((c) => c.key !== 'key-in-group')]);
}
