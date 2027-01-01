/**
 * Revocation for delegation by certificate (exhibit 05), and the two questions a verifier asks.
 *
 * BPW's Construction 4.1 has no revocation and its proxy signature carries no date. This module adds
 * both, as lab adaptations (docs/decisions.md item 17):
 *
 *   certificate id:        SHA-256(certPayload(j, pk_j, ω) || R || s) of the certificate (R, s),
 *                          standing in for the serial number an X.509 CRL lists (RFC 5280 section 3.3)
 *   revocation record:     S(sk_i, 10 || lp(certificate id) || u32be(revokedOn)) — the two-bit tag 10 is
 *                          the one value Construction 4.1's tags (11, 00, 01) leave free
 *   dated proxy signature: S(sk_j, 01 || lp(pk_i) || lp(M) || u32be(claimedOn)) — the date is the
 *                          proxy's own claim, signed with its own key
 *   time-stamp token:      S(sk_tsa, lp("time-stamp") || lp(SHA-256(dated payload || R || s)) || u32be(time))
 *
 * A record is honoured only if it verifies under the key the certificate itself verifies under
 * (Alice's). The directory publishes records as they are posted: like a CRL, a record is trusted for
 * its signature, not for the channel it came through. A record revokes from its date on, inclusive.
 *
 * The verifier answers two separate questions: was the key authorised on the day the signature says
 * it was made (or, when a trusted time-stamp is required, the day the time-stamp says), and is it
 * authorised on the verifier's own date. Without a time-stamp the first question rests on a date the
 * proxy wrote: a revoked proxy can backdate, and every check passes.
 */
import { concat, enc, fromHex, hexOf, lp, u32be } from '../group/bytes';
import { check, verdictOf, type CheckRow, type Verdict } from '../group/checks';
import { elementBytes, scalarBytes } from '../group/group';
import { sign, verify, type Signature } from '../group/schnorr';
import { sha256Bytes } from '../group/sha256';
import { certPayload, TAG_PROXY, type CertProxySignature, type Directory } from './cert';
import { fmtDate, spaceChecks } from './warrant';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export const TAG_REVOKE = 0x02;

/** The certificate's identifier: a hash of everything in it, signature included (BPW mode). */
export function certId(ps: Pick<CertProxySignature, 'j' | 'pk' | 'warrant' | 'cert'>): string {
  return hexOf(sha256Bytes(concat(certPayload(ps.j, ps.pk, ps.warrant, 'bpw'), elementBytes(ps.cert.R), scalarBytes(ps.cert.s))));
}

export interface RevocationRecord {
  readonly certId: string;
  /** YYYYMMDD; the certificate authorises nothing on this day or after. */
  readonly revokedOn: number;
  readonly sig: Signature;
}

export const revocationPayload = (id: string, revokedOn: number): Uint8Array => concat(Uint8Array.of(TAG_REVOKE), lp(fromHex(id)), u32be(revokedOn));

export function revoke(sk: bigint, id: string, revokedOn: number, random: RandomBytes = DEFAULT_BYTES): RevocationRecord {
  return { certId: id, revokedOn, sig: sign(sk, revocationPayload(id, revokedOn), random) };
}

/** A record counts only if it verifies under the issuer's key — the key the certificate verifies under. */
export function verifyRevocation(issuer: bigint, r: RevocationRecord): Verdict {
  return verify(issuer, revocationPayload(r.certId, r.revokedOn), r.sig, 'Alice’s key');
}

export interface DatedProxySignature extends CertProxySignature {
  /** The date the proxy wrote into what it signed. Nothing but the proxy vouches for it. */
  readonly claimedOn: number;
}

export const datedPayload = (pki: bigint, message: string, claimedOn: number): Uint8Array =>
  concat(Uint8Array.of(TAG_PROXY), lp(elementBytes(pki)), lp(enc(message)), u32be(claimedOn));

export interface TimeStamp {
  readonly time: number;
  readonly sig: Signature;
}

/** The message imprint a time-stamp authority signs: a hash of the whole dated proxy signature. */
export function imprint(pki: bigint, message: string, ps: DatedProxySignature): Uint8Array {
  return sha256Bytes(concat(datedPayload(pki, message, ps.claimedOn), elementBytes(ps.sig.R), scalarBytes(ps.sig.s)));
}
export const timeStampPayload = (digest: Uint8Array, time: number): Uint8Array => concat(lp(enc('time-stamp')), lp(digest), u32be(time));

export function timeStamp(skTsa: bigint, digest: Uint8Array, time: number, random: RandomBytes = DEFAULT_BYTES): TimeStamp {
  return { time, sig: sign(skTsa, timeStampPayload(digest, time), random) };
}

export interface RecordSeen {
  readonly record: RevocationRecord;
  /** The record's own signature, checked under the issuer's key. */
  readonly verdict: Verdict;
  /** Does it name this certificate? */
  readonly thisCert: boolean;
}

/** The directory's records for one certificate, each checked under the issuer's key. */
export function recordsSeen(issuer: bigint, id: string, records: readonly RevocationRecord[]): RecordSeen[] {
  return records.map((record) => ({ record, verdict: verifyRevocation(issuer, record), thisCert: record.certId === id }));
}

/** Revoked as of `day`: some honoured record names this certificate with a date on or before `day`. */
export function revokedAsOf(seen: readonly RecordSeen[], day: number): RevocationRecord | null {
  const hit = seen.filter((x) => x.verdict.ok && x.thisCert && x.record.revokedOn <= day).sort((a, b) => a.record.revokedOn - b.record.revokedOn)[0];
  return hit ? hit.record : null;
}

/** Every check of a dated proxy signature, as of one day: BPW's checks, the window, and revocation. */
export function verifyAsOf(pki: bigint, message: string, ps: DatedProxySignature, day: number, directory: Directory, seen: readonly RecordSeen[]): Verdict {
  const certV = verify(pki, certPayload(ps.j, ps.pk, ps.warrant, 'bpw'), ps.cert, 'the original signer’s key');
  const sigV = verify(ps.pk, datedPayload(pki, message, ps.claimedOn), ps.sig, 'the proxy’s own key');
  const registered = directory.get(ps.j) ?? [];
  const revoked = revokedAsOf(seen, day);
  const rows: CheckRow[] = [
    check('cert', certV.ok, `the certificate verifies under the original signer’s key${certV.ok ? '' : ` (${certV.reason})`}`),
    check('proxy-registered', registered.includes(ps.pk), `the key in the signature is registered to ${ps.j}`),
    check('proxy-sig', sigV.ok, `the proxy’s signature, date included, verifies under that key${sigV.ok ? '' : ` (${sigV.reason})`}`),
    ...spaceChecks(ps.warrant, message, day),
    check('not-revoked', revoked === null, revoked ? `the certificate is revoked on ${fmtDate(day)}: Alice revoked it from ${fmtDate(revoked.revokedOn)}` : `the certificate is not revoked on ${fmtDate(day)}`),
  ];
  return verdictOf(rows);
}

export interface Lifecycle {
  /** The day question 1 is asked about, and where that day came from. */
  readonly signedAt: number;
  readonly signedAtSource: 'claimed' | 'time-stamp';
  /** The time-stamp's own check, when one is required; null when it is not. */
  readonly stamp: Verdict | null;
  readonly seen: readonly RecordSeen[];
  /** Question 1: was the key authorised when the signature (or its time-stamp) says it was made? */
  readonly then: Verdict;
  /** Question 2: is it authorised now, on the verifier's date? */
  readonly now: Verdict;
}

/**
 * Both questions. With `tsa`, question 1 is asked about the time-stamp's date, and a time-stamp that
 * does not verify under the authority's key, or does not cover this signature, fails it.
 */
export function lifecycle(
  pki: bigint, message: string, ps: DatedProxySignature, today: number, directory: Directory, records: readonly RevocationRecord[],
  tsa?: { key: bigint; token: TimeStamp | null },
): Lifecycle {
  const seen = recordsSeen(pki, certId(ps), records);
  let stamp: Verdict | null = null;
  let signedAt = ps.claimedOn;
  let source: Lifecycle['signedAtSource'] = 'claimed';
  if (tsa) {
    stamp = tsa.token
      ? verify(tsa.key, timeStampPayload(imprint(pki, message, ps), tsa.token.time), tsa.token.sig, 'the time-stamp authority’s key')
      : verdictOf([check('equation', false, 'a trusted time-stamp is attached')]);
    if (tsa.token) signedAt = tsa.token.time;
    source = 'time-stamp';
  }
  const base = verifyAsOf(pki, message, ps, signedAt, directory, seen);
  const then = stamp ? verdictOf([check('time-stamp', stamp.ok, `the time-stamp verifies under the time-stamp authority’s key and covers this signature${stamp.ok ? '' : ` (${stamp.reason})`}`), ...base.checks]) : base;
  return { signedAt, signedAtSource: source, stamp, seen, then, now: verifyAsOf(pki, message, ps, today, directory, seen) };
}
