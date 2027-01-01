/**
 * Delegation by certificate — Boldyreva–Palacio–Warinschi, Construction 4.1 (section 4 of the ePrint
 * version read for this lab; J. Cryptology 25(1), 2012), over the Schnorr scheme of group/schnorr.ts.
 *
 *   standard signature on M:   S(sk, 11 || M)
 *   certificate for proxy j:   cert = S(sk_i, 00 || j || pk_j || ω)
 *   proxy signature on M ∈ ω:  (j, ω, pk_j, cert, S(sk_j, 01 || pk_i || M))
 *   verification:              V(pk_i, 00||j||pk||ω, cert) ∧ V(pk, 01||pk_i||M, σ) ∧ M ∈ ω
 *
 * Encodings: each two-bit tag is one byte (11 → 0x03, 00 → 0x00, 01 → 0x01); j is lp(UTF-8 name),
 * keys are lp(256-byte element), ω is lp(encodeWarrant(ω)), M is lp(UTF-8 message).
 *
 * The printed PV takes pk from the proxy signature itself. This lab's verifier also looks j up in a
 * public-key directory and requires pk to be j's registered key; without that, the original signer
 * could certify its own key under the proxy's name (see docs/accuracy-findings.md). The directory
 * alone is not enough either: a name may hold several keys, and the certificate says which ONE of
 * them was delegated to.
 *
 * NAIVE mode (isolated, never the default, marked broken on the page) is BPW's "naive implementation":
 * no tags, and the proxy does not sign pk_i. BPW section 4 show a standard signature then doubles as a
 * proxy signature.
 */
import { concat, enc, lp } from '../group/bytes';
import { check, verdictOf, type CheckRow, type Verdict } from '../group/checks';
import { elementBytes } from '../group/group';
import { sign, verify, type Signature } from '../group/schnorr';
import { encodeWarrant, spaceChecks, type Warrant } from './warrant';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export type CertMode = 'bpw' | 'naive';
export const TAG_STANDARD = 0x03;
export const TAG_CERT = 0x00;
export const TAG_PROXY = 0x01;

export function standardPayload(message: string, mode: CertMode): Uint8Array {
  return mode === 'bpw' ? concat(Uint8Array.of(TAG_STANDARD), enc(message)) : enc(message);
}
export function certPayload(j: string, pkj: bigint, w: Warrant, mode: CertMode): Uint8Array {
  const body = concat(lp(enc(j)), lp(elementBytes(pkj)), lp(encodeWarrant(w)));
  return mode === 'bpw' ? concat(Uint8Array.of(TAG_CERT), body) : body;
}
export function proxyPayload(pki: bigint, message: string, mode: CertMode): Uint8Array {
  return mode === 'bpw' ? concat(Uint8Array.of(TAG_PROXY), lp(elementBytes(pki)), lp(enc(message))) : enc(message);
}

export interface CertProxySignature {
  readonly j: string;
  readonly warrant: Warrant;
  readonly pk: bigint;
  readonly cert: Signature;
  readonly sig: Signature;
}

export const standardSign = (sk: bigint, message: string, mode: CertMode, random: RandomBytes = DEFAULT_BYTES): Signature => sign(sk, standardPayload(message, mode), random);
export const standardVerify = (pk: bigint, message: string, s: Signature, mode: CertMode): Verdict => verify(pk, standardPayload(message, mode), s);

export const certify = (ski: bigint, j: string, pkj: bigint, w: Warrant, mode: CertMode, random: RandomBytes = DEFAULT_BYTES): Signature => sign(ski, certPayload(j, pkj, w, mode), random);

/** PS: returns null (⊥) when M ∉ ω, as Construction 4.1 says. */
export function proxySign(skj: bigint, pki: bigint, j: string, pkj: bigint, w: Warrant, cert: Signature, message: string, mode: CertMode, random: RandomBytes = DEFAULT_BYTES): CertProxySignature | null {
  if (!message.startsWith(w.prefix)) return null;
  return { j, warrant: w, pk: pkj, cert, sig: sign(skj, proxyPayload(pki, message, mode), random) };
}

/** The public-key directory: every key registered to each name (a name may hold several keys). */
export type Directory = ReadonlyMap<string, readonly bigint[]>;

/** PV, with the directory lookup that binds j to its registered keys. */
export function verifyProxy(pki: bigint, message: string, ps: CertProxySignature, today: number, directory: Directory, mode: CertMode): Verdict {
  const certV = verify(pki, certPayload(ps.j, ps.pk, ps.warrant, mode), ps.cert, 'the original signer’s key');
  const sigV = verify(ps.pk, proxyPayload(pki, message, mode), ps.sig, 'the proxy’s own key');
  const registered = directory.get(ps.j) ?? [];
  const rows: CheckRow[] = [
    check('cert', certV.ok, `the certificate verifies under the original signer’s key${certV.ok ? '' : ` (${certV.reason})`}`),
    check('proxy-registered', registered.includes(ps.pk), `the key in the signature is registered to ${ps.j}`),
    check('proxy-sig', sigV.ok, `the proxy’s signature verifies under that key${sigV.ok ? '' : ` (${sigV.reason})`}`),
    ...spaceChecks(ps.warrant, message, today),
  ];
  return verdictOf(rows);
}

/** The proxy's own check of a certificate it is handed. */
export function verifyCertOnly(pki: bigint, j: string, pkj: bigint, w: Warrant, c: Signature, mode: CertMode): Verdict {
  return verify(pki, certPayload(j, pkj, w, mode), c, 'the original signer’s key');
}
