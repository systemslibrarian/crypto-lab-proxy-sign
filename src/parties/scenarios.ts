/**
 * The exhibits' experiments, run by three separate parties. Every verdict the page shows comes from
 * one of these functions calling the real verifier; the UI only lays the results out.
 */
import * as muo from '../proxy/muo';
import * as lkk from '../proxy/lkk';
import * as cert from '../proxy/cert';
import * as rev from '../proxy/revocation';
import { enc } from '../group/bytes';
import type { Verdict } from '../group/checks';
import { Q } from '../group/group';
import { keygen, sign, verify, type KeyPair, type Signature } from '../group/schnorr';
import type { Warrant } from '../proxy/warrant';
import { OriginalSigner } from './original';
import { ProxySigner } from './proxy';
import { TimeStampAuthority } from './tsa';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export const TODAY = 20270115;
export const WARRANT: Warrant = { prefix: 'Purchase order: ', notBefore: 20270101, notAfter: 20270131 };
export const HONEST_MESSAGE = 'Purchase order: 40 reams of paper';
export const ALICE_MESSAGE = 'Purchase order: 500 laptops';
export const OUTSIDE_MESSAGE = 'Bank transfer: 250000 to account 0417';
export const NAMES = { original: 'Alice', proxy: 'Bob', verifier: 'Victor', thief: 'Mallory' } as const;

/* ── Exhibit 02: plain Schnorr ─────────────────────────────────────────── */

export interface SchnorrRun {
  readonly keys: KeyPair;
  readonly message: string;
  readonly sig: Signature;
  readonly verdict: Verdict;
  readonly checked: string;
  readonly checkedVerdict: Verdict;
}
export function schnorrRun(message: string, checked: string, random: RandomBytes = DEFAULT_BYTES): SchnorrRun {
  const keys = keygen(random);
  const sig = sign(keys.x, enc(message), random);
  return { keys, message, sig, verdict: verify(keys.y, enc(message), sig), checked, checkedVerdict: verify(keys.y, enc(checked), sig) };
}

/* ── Exhibit 03: MUO partial delegation ─────────────────────────────────── */

export interface MuoRun {
  readonly y: bigint;
  readonly delivery: muo.MuoProxy;
  readonly proxyCheck: Verdict;
  readonly yPrime: bigint;
  readonly message: string;
  readonly ps: muo.MuoSignature;
  readonly verdict: Verdict;
  /** The same signature checked under y alone (acceptance check B: must fail). */
  readonly underY: Verdict;
}
export function muoRun(message: string, random: RandomBytes = DEFAULT_BYTES): MuoRun {
  const alice = new OriginalSigner(NAMES.original, random);
  const bob = ProxySigner.create(NAMES.proxy, random);
  const delivery = alice.muoDelegate();
  const proxyCheck = bob.muoAccept(alice.y, delivery);
  const ps = bob.muoSign(message);
  return {
    y: alice.y, delivery, proxyCheck, yPrime: muo.proxyPublic(alice.y, delivery.K), message, ps,
    verdict: muo.verifyProxy(alice.y, message, ps),
    underY: verify(alice.y, enc(message), ps.sig, 'Alice’s own key y'),
  };
}

/* ── Exhibit 04: the flaw ───────────────────────────────────────────────── */

export interface FlawRun {
  readonly y: bigint;
  readonly K: bigint;
  readonly bobMessage: string;
  readonly bobSig: muo.MuoSignature;
  readonly bobVerdict: Verdict;
  readonly aliceMessage: string;
  readonly aliceSig: muo.MuoSignature;
  readonly aliceVerdict: Verdict;
  /** LKK, the warrant-and-own-key patch, and the WBZD forgery on it. */
  readonly lkk: { yA: bigint; yB: bigint; delegation: lkk.LkkDelegation; bobSig: lkk.LkkSignature; bobVerdict: Verdict; aliceSig: lkk.LkkSignature; aliceVerdict: Verdict };
  /** The same attempt under delegation by certificate: every try rejected. */
  readonly cert: { attempts: { label: string; verdict: Verdict }[] };
}
export function flawRun(aliceMessage: string, random: RandomBytes = DEFAULT_BYTES): FlawRun {
  const alice = new OriginalSigner(NAMES.original, random);
  const bob = ProxySigner.create(NAMES.proxy, random);
  const delivery = alice.muoDelegate();
  bob.muoAccept(alice.y, delivery);
  const bobSig = bob.muoSign(HONEST_MESSAGE);
  const aliceSig = alice.muoSignAsProxy(delivery.K, aliceMessage);

  const yB = bob.publicKey();
  const d = alice.lkkDelegate(WARRANT);
  bob.lkkAccept(alice.y, d);
  const lkkBob = bob.lkkSign(HONEST_MESSAGE);
  const lkkAlice = alice.lkkFrame(yB, WARRANT, aliceMessage);

  const c = certSetup(random, alice, bob);
  const attempts = alice.certAttempts(NAMES.proxy, bob.y, WARRANT, aliceMessage, 'bpw').map((a) => ({ label: a.label, verdict: cert.verifyProxy(alice.y, aliceMessage, a.ps, TODAY, c.directory, 'bpw') }));

  return {
    y: alice.y, K: delivery.K,
    bobMessage: HONEST_MESSAGE, bobSig, bobVerdict: muo.verifyProxy(alice.y, HONEST_MESSAGE, bobSig),
    aliceMessage, aliceSig, aliceVerdict: muo.verifyProxy(alice.y, aliceMessage, aliceSig),
    lkk: {
      yA: alice.y, yB, delegation: d,
      bobSig: lkkBob, bobVerdict: lkk.verifyProxy(alice.y, yB, HONEST_MESSAGE, lkkBob, TODAY),
      aliceSig: lkkAlice, aliceVerdict: lkk.verifyProxy(alice.y, yB, aliceMessage, lkkAlice, TODAY),
    },
    cert: { attempts },
  };
}

/* ── Exhibit 05: delegation by certificate ──────────────────────────────── */

export interface CertSetup {
  readonly alice: OriginalSigner;
  readonly bob: ProxySigner;
  /** Bob's old laptop key: still registered to Bob, never certified. Mallory stole it. */
  readonly bobOld: ProxySigner;
  readonly directory: cert.Directory;
  readonly certificate: Signature;
  readonly accepted: Verdict;
}
/** Alice, Bob with his own key, and the certificate Alice writes for Bob's current key. */
export function certSetup(random: RandomBytes = DEFAULT_BYTES, alice = new OriginalSigner(NAMES.original, random), bob = ProxySigner.create(NAMES.proxy, random), mode: cert.CertMode = 'bpw'): CertSetup {
  const bobOld = ProxySigner.create(NAMES.proxy, random);
  const directory: cert.Directory = new Map([[NAMES.original, [alice.y]], [NAMES.proxy, [bob.publicKey(), bobOld.y]]]);
  const certificate = alice.certDesignate(NAMES.proxy, bob.y, WARRANT, mode);
  const accepted = bob.certAccept(alice.y, WARRANT, certificate, mode);
  return { alice, bob, bobOld, directory, certificate, accepted };
}

export type CertCase = 'honest' | 'expired' | 'outside' | 'malformed' | 'old-key';
export interface CertRun {
  readonly aliceY: bigint;
  readonly bobPk: bigint;
  readonly mode: cert.CertMode;
  readonly today: number;
  readonly message: string;
  readonly caseId: CertCase;
  readonly ps: cert.CertProxySignature | null;
  readonly verdict: Verdict | null;
  /** The day Bob signed. The signature carries no date; a verifier could learn it only from a trusted timestamp. */
  readonly signedOn: number;
  /** The same checks run as of `signedOn` (review P1): was Bob authorised when he signed, as against now? */
  readonly atSigning: Verdict | null;
  readonly aliceAttempts: { label: string; verdict: Verdict }[];
  /** BPW's first naive-implementation attack: Bob's STANDARD signature presented as a proxy signature. */
  readonly standardAsProxy: Verdict;
}
export function certRun(caseId: CertCase, mode: cert.CertMode, random: RandomBytes = DEFAULT_BYTES): CertRun {
  const s = certSetup(random, undefined, undefined, mode);
  const today = caseId === 'expired' ? 20270204 : TODAY;
  const message = caseId === 'outside' ? OUTSIDE_MESSAGE : HONEST_MESSAGE;
  let ps: cert.CertProxySignature | null;
  if (caseId === 'outside') {
    // Bob's signing algorithm refuses (⊥); a proxy that signs anyway is still rejected by the verifier.
    ps = s.bob.certSign(message, mode) ?? { j: NAMES.proxy, warrant: WARRANT, pk: s.bob.y, cert: s.certificate, sig: s.bob.signProxyPayload(s.alice.y, message, mode) };
  } else if (caseId === 'old-key') {
    ps = { j: NAMES.proxy, warrant: WARRANT, pk: s.bobOld.y, cert: s.certificate, sig: s.bobOld.signProxyPayload(s.alice.y, message, mode) };
  } else {
    ps = s.bob.certSign(message, mode);
    if (ps && caseId === 'malformed') ps = { ...ps, sig: { R: ps.sig.R, s: ps.sig.s + Q } };
  }
  const bobStandard = s.bob.standardSign(ALICE_MESSAGE, mode);
  const standardAsProxy = cert.verifyProxy(s.alice.y, ALICE_MESSAGE, { j: NAMES.proxy, warrant: WARRANT, pk: s.bob.y, cert: s.certificate, sig: bobStandard }, TODAY, s.directory, mode);
  return {
    aliceY: s.alice.y, bobPk: s.bob.y, mode, today, message, caseId, ps,
    verdict: ps ? cert.verifyProxy(s.alice.y, message, ps, today, s.directory, mode) : null,
    signedOn: TODAY,
    atSigning: ps ? cert.verifyProxy(s.alice.y, message, ps, TODAY, s.directory, mode) : null,
    aliceAttempts: s.alice.certAttempts(NAMES.proxy, s.bob.y, WARRANT, ALICE_MESSAGE, mode).map((a) => ({ label: a.label, verdict: cert.verifyProxy(s.alice.y, ALICE_MESSAGE, a.ps, TODAY, s.directory, mode) })),
    standardAsProxy,
  };
}

/* ── Exhibit 05, continued: revocation, then and now ─────────────────── */

export const REVOKED_ON = 20270120;
export const SIGNED_LATE = 20270122;
export const CHECKED_ON = 20270125;
export const FORGED_REVOKED_ON = 20270110;

export type RevCase = 'in-force' | 'revoked-later' | 'signed-after' | 'backdated' | 'backdated-stamped' | 'forged-revocation';
export interface RevocationRun {
  readonly caseId: RevCase;
  readonly aliceY: bigint;
  readonly bobPk: bigint;
  readonly tsaY: bigint | null;
  readonly message: string;
  /** The day Bob really signed, known to the simulation and to nobody Victor can ask. */
  readonly actuallySignedOn: number;
  readonly ps: rev.DatedProxySignature;
  readonly certId: string;
  /** Who posted each record in the directory. */
  readonly posted: { by: string; record: rev.RevocationRecord }[];
  readonly token: rev.TimeStamp | null;
  readonly today: number;
  readonly result: rev.Lifecycle;
}

/**
 * Alice certifies Bob; Bob signs; perhaps Alice revokes; Victor asks both questions on 2027-01-25,
 * inside the warrant's window, so any "now" refusal is revocation and not expiry.
 */
export function revocationRun(caseId: RevCase, random: RandomBytes = DEFAULT_BYTES): RevocationRun {
  const s = certSetup(random);
  const message = HONEST_MESSAGE;
  const late = caseId === 'signed-after' || caseId === 'backdated' || caseId === 'backdated-stamped';
  const actuallySignedOn = late ? SIGNED_LATE : TODAY;
  // Backdating: Bob signs on the 22nd and writes the 15th.
  const claimedOn = caseId === 'backdated' || caseId === 'backdated-stamped' ? TODAY : actuallySignedOn;
  const ps = s.bob.certSignDated(message, claimedOn);
  if (!ps) throw new Error('The honest message is inside ω.');
  const id = rev.certId(ps);
  const posted: { by: string; record: rev.RevocationRecord }[] = [];
  if (caseId !== 'in-force' && caseId !== 'forged-revocation') posted.push({ by: NAMES.original, record: s.alice.revoke(id, REVOKED_ON) });
  if (caseId === 'forged-revocation') {
    const mallory = keygen(random);
    posted.push({ by: NAMES.thief, record: rev.revoke(mallory.x, id, FORGED_REVOKED_ON, random) });
  }
  let tsa: TimeStampAuthority | null = null;
  let token: rev.TimeStamp | null = null;
  if (caseId === 'backdated-stamped') {
    tsa = new TimeStampAuthority(random);
    token = tsa.stamp(rev.imprint(s.alice.y, message, ps), actuallySignedOn);
  }
  const directory: cert.Directory = tsa ? new Map([...s.directory, ['Time-stamp authority', [tsa.y]]]) : s.directory;
  const result = rev.lifecycle(s.alice.y, message, ps, CHECKED_ON, directory, posted.map((p) => p.record), tsa ? { key: directory.get('Time-stamp authority')![0], token } : undefined);
  return { caseId, aliceY: s.alice.y, bobPk: s.bob.y, tsaY: tsa?.y ?? null, message, actuallySignedOn, ps, certId: id, posted, token, today: CHECKED_ON, result };
}

/* ── Exhibit 06: the property table, every cell measured ───────────────── */

export type Scheme = 'muo' | 'lkk' | 'naive' | 'bpw';
export const SCHEMES: readonly Scheme[] = ['muo', 'lkk', 'naive', 'bpw'];
export const SCHEME_LABELS: Record<Scheme, string> = { muo: 'MUO partial delegation', lkk: 'LKK warrant + own key', naive: 'Naive certificate', bpw: 'BPW certificate' };
export type PropertyKey = 'verifies' | 'original-cannot' | 'names-proxy' | 'standard-not-proxy' | 'space';
export interface PropertyRow {
  readonly key: PropertyKey;
  readonly cells: Record<Scheme, boolean>;
}

/**
 * Runs every scheme through five experiments. true means the property held in this run.
 * - verifies: Bob's honest proxy signature verifies.
 * - original-cannot: every signature Alice made in Bob's name was rejected.
 * - names-proxy: Victor, trying each key in the directory, finds Bob as the signer.
 * - standard-not-proxy: Bob's ordinary signature, repackaged, is rejected as a proxy signature.
 * - space: a proxy signature on a message outside the delegated space is rejected.
 */
export function propertyTable(random: RandomBytes = DEFAULT_BYTES): PropertyRow[] {
  const alice = new OriginalSigner(NAMES.original, random);
  const bob = ProxySigner.create(NAMES.proxy, random);
  const carol = ProxySigner.create('Carol', random);
  const keys: [string, bigint][] = [[NAMES.proxy, bob.publicKey()], ['Carol', carol.y]];

  // MUO
  const mdel = alice.muoDelegate();
  bob.muoAccept(alice.y, mdel);
  const mBob = bob.muoSign(HONEST_MESSAGE);
  const muoVerifies = muo.verifyProxy(alice.y, HONEST_MESSAGE, mBob).ok;
  const muoAlice = muo.verifyProxy(alice.y, ALICE_MESSAGE, alice.muoSignAsProxy(mdel.K, ALICE_MESSAGE)).ok;
  // Which registered key made it? An MUO signature verifies under y' only; no proxy key is involved.
  const muoNamed = keys.some(([, k]) => verify(k, enc(HONEST_MESSAGE), mBob.sig).ok);
  const bobStdMuo = bob.standardSign(ALICE_MESSAGE, 'naive');
  const muoStd = muo.verifyProxy(alice.y, ALICE_MESSAGE, { K: mdel.K, sig: bobStdMuo }).ok;
  const muoOutside = muo.verifyProxy(alice.y, OUTSIDE_MESSAGE, bob.muoSign(OUTSIDE_MESSAGE)).ok;

  // LKK
  const ldel = alice.lkkDelegate(WARRANT);
  bob.lkkAccept(alice.y, ldel);
  const lBob = bob.lkkSign(HONEST_MESSAGE);
  const lkkVerifies = lkk.verifyProxy(alice.y, bob.y, HONEST_MESSAGE, lBob, TODAY).ok;
  const lkkAlice = lkk.verifyProxy(alice.y, bob.y, ALICE_MESSAGE, alice.lkkFrame(bob.y, WARRANT, ALICE_MESSAGE), TODAY).ok;
  const lkkNamed = keys.filter(([, k]) => lkk.verifyProxy(alice.y, k, HONEST_MESSAGE, lBob, TODAY).ok).map(([n]) => n).join() === NAMES.proxy;
  const lkkStd = lkk.verifyProxy(alice.y, bob.y, ALICE_MESSAGE, { warrant: WARRANT, rA: ldel.rA, sig: bob.standardSign(ALICE_MESSAGE, 'naive') }, TODAY).ok;
  const lkkOutside = lkk.verifyProxy(alice.y, bob.y, OUTSIDE_MESSAGE, bob.lkkSign(OUTSIDE_MESSAGE), TODAY).ok;

  const certCells = (mode: cert.CertMode) => {
    const s = certSetup(random, undefined, undefined, mode);
    const ps = s.bob.certSign(HONEST_MESSAGE, mode);
    const verifies = ps !== null && cert.verifyProxy(s.alice.y, HONEST_MESSAGE, ps, TODAY, s.directory, mode).ok;
    const aliceOk = s.alice.certAttempts(NAMES.proxy, s.bob.y, WARRANT, ALICE_MESSAGE, mode).some((a) => cert.verifyProxy(s.alice.y, ALICE_MESSAGE, a.ps, TODAY, s.directory, mode).ok);
    const named = ps !== null && cert.verifyProxy(s.alice.y, HONEST_MESSAGE, ps, TODAY, s.directory, mode).ok && ps.j === NAMES.proxy;
    const std = cert.verifyProxy(s.alice.y, ALICE_MESSAGE, { j: NAMES.proxy, warrant: WARRANT, pk: s.bob.y, cert: s.certificate, sig: s.bob.standardSign(ALICE_MESSAGE, mode) }, TODAY, s.directory, mode).ok;
    const outside = cert.verifyProxy(s.alice.y, OUTSIDE_MESSAGE, { j: NAMES.proxy, warrant: WARRANT, pk: s.bob.y, cert: s.certificate, sig: s.bob.signProxyPayload(s.alice.y, OUTSIDE_MESSAGE, mode) }, TODAY, s.directory, mode).ok;
    return { verifies, aliceOk, named, std, outside };
  };
  const nv = certCells('naive');
  const bp = certCells('bpw');
  return [
    { key: 'verifies', cells: { muo: muoVerifies, lkk: lkkVerifies, naive: nv.verifies, bpw: bp.verifies } },
    { key: 'original-cannot', cells: { muo: !muoAlice, lkk: !lkkAlice, naive: !nv.aliceOk, bpw: !bp.aliceOk } },
    { key: 'names-proxy', cells: { muo: muoNamed, lkk: lkkNamed, naive: nv.named, bpw: bp.named } },
    { key: 'standard-not-proxy', cells: { muo: !muoStd, lkk: !lkkStd, naive: !nv.std, bpw: !bp.std } },
    { key: 'space', cells: { muo: !muoOutside, lkk: !lkkOutside, naive: !nv.outside, bpw: !bp.outside } },
  ];
}
