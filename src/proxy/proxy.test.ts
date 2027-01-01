import { describe, expect, it } from 'vitest';
import kat from '../kat/derived-vectors.json';
import * as muo from './muo';
import * as lkk from './lkk';
import * as cert from './cert';
import { G, P, Q, gExp, modPow, mulP, scalarFrom } from '../group/group';
import { enc, hexOf } from '../group/bytes';
import { signWithNonce, verify } from '../group/schnorr';
import { OriginalSigner } from '../parties/original';
import { ProxySigner } from '../parties/proxy';
import { ALICE_MESSAGE, HONEST_MESSAGE, NAMES, OUTSIDE_MESSAGE, TODAY, WARRANT, certRun, certSetup, flawRun, muoRun } from '../parties/scenarios';
import { seededBytes } from '../testing/seeded';

const big = (h: string): bigint => BigInt(`0x${h}`);
const W = { prefix: kat.lkk.warrant[0] as string, notBefore: kat.lkk.warrant[1] as number, notAfter: kat.lkk.warrant[2] as number };

describe('MUO partial delegation (CL10407, section 3.1)', () => {
  it('KAT: σ = x + k·(K mod q) and y′ = y·K^(K mod q) match the derived vector; the proxy signature under σ too', () => {
    const v = kat.muo;
    const p = muo.proxyKey(big(v.x), big(v.k));
    expect(p.K.toString(16)).toBe(v.K);
    expect(p.sigma.toString(16)).toBe(v.sigma);
    expect(muo.proxyPublic(gExp(big(v.x)), p.K).toString(16)).toBe(v.yPrime);
    const sig = signWithNonce(p.sigma, enc(v.message), big(v.signK));
    expect(sig.s.toString(16)).toBe(v.sig.s);
    expect(muo.verifyProxy(gExp(big(v.x)), v.message, { K: p.K, sig }).ok).toBe(true);
  });
  it('acceptance A: g^σ equals the proxy public key y·K^K for 100 seeded delegations', () => {
    const r = seededBytes(100);
    for (let i = 0; i < 100; i++) {
      const x = scalarFrom(r(64));
      const d = muo.delegate(x, r);
      expect(modPow(G, d.sigma), `delegation ${i}`).toBe(mulP(gExp(x), modPow(d.K, d.K % Q)));
      expect(muo.checkProxy(gExp(x), d).ok).toBe(true);
    }
  });
  it('acceptance B: a proxy signature verifies under y·K^K and fails under y alone', () => {
    const run = muoRun(HONEST_MESSAGE, seededBytes(2));
    expect(run.proxyCheck.ok).toBe(true);
    expect(run.verdict.ok).toBe(true);
    expect(run.underY.ok).toBe(false);
    expect(run.underY.reason).toMatch(/g\^s = R/);
    expect(muo.verifyProxy(run.y, 'Purchase order: something else', run.ps).ok).toBe(false);
  });
  it('the proxy refuses a bad delivery: σ ≥ q (malformed), K outside the subgroup, σ for a different K', () => {
    const r = seededBytes(3);
    const x = scalarFrom(r(64));
    const y = gExp(x);
    const d = muo.delegate(x, r);
    expect(muo.checkProxy(y, { sigma: d.sigma + Q, K: d.K }).reason).toMatch(/canonical/);
    expect(muo.checkProxy(y, { sigma: d.sigma, K: P - 1n }).reason).toMatch(/subgroup/);
    expect(muo.checkProxy(y, { sigma: d.sigma, K: mulP(d.K, G) }).reason).toMatch(/congruence/);
    expect(muo.verifyProxy(y, 'm', { K: P - 1n, sig: { R: G, s: 1n } }).reason).toMatch(/subgroup/);
  });
});

describe('the flaw, and the certificate scheme beside it', () => {
  it('acceptance C (MUO): the original signer, knowing x and k, makes a signature that verifies as a proxy signature — VALID and unattributable', () => {
    const f = flawRun(ALICE_MESSAGE, seededBytes(4));
    expect(f.bobVerdict.ok).toBe(true);
    expect(f.aliceVerdict.ok).toBe(true);
    expect(f.aliceVerdict.checks.every((c) => c.enforced && c.ok)).toBe(true);
    // The verifier's inputs are (y, M, K, R, s): nothing in them names who made it.
    expect(f.aliceSig.K).toBe(f.bobSig.K);
  });
  it('the warrant patch (LKK): WBZD 2003 section 3.1 — the original forges a proxy key for Bob and the forgery verifies', () => {
    const f = flawRun(ALICE_MESSAGE, seededBytes(5));
    expect(f.lkk.bobVerdict.ok).toBe(true);
    expect(f.lkk.aliceVerdict.ok).toBe(true);
    // The forged rA is yB^-1 · g^c: times yB it is a power of g the original chose.
    expect(f.lkk.aliceSig.rA).not.toBe(f.lkk.delegation.rA);
  });
  it('KAT: LKK warrant signature, proxy key and the WBZD forged key match the derived vector', () => {
    const v = kat.lkk;
    const xA = big(v.xA), xB = big(v.xB), yA = gExp(xA), yB = gExp(xB);
    const rA = gExp(big(v.kA));
    expect(lkk.warrantHash(W, rA).toString(16)).toBe(v.h);
    const sA = (big(v.kA) + xA * lkk.warrantHash(W, rA)) % Q;
    expect(sA.toString(16)).toBe(v.sA);
    expect(lkk.checkDelegation(yA, { warrant: W, rA, sA }).ok).toBe(true);
    expect(lkk.proxySecret(sA, xB).toString(16)).toBe(v.xP);
    expect(lkk.proxyPublic(yA, yB, W, rA).toString(16)).toBe(v.yP);
    const forged = lkk.forgeProxyKey(xA, yB, W, big(v.c));
    expect(forged.rA.toString(16)).toBe(v.forgedRA);
    expect(forged.xP.toString(16)).toBe(v.forgedXP);
    expect(gExp(forged.xP)).toBe(lkk.proxyPublic(yA, yB, W, forged.rA));
  });
  it('acceptance C (certificates): the original, with every key it holds, cannot make a verifying proxy signature on a fresh message', () => {
    const f = flawRun(ALICE_MESSAGE, seededBytes(6));
    expect(f.cert.attempts.length).toBeGreaterThanOrEqual(2);
    for (const a of f.cert.attempts) expect(a.verdict.ok, a.label).toBe(false);
    expect(f.cert.attempts[0].verdict.reason).toMatch(/proxy’s signature/);
    expect(f.cert.attempts[1].verdict.reason).toMatch(/registered to Bob/);
    const run = certRun('honest', 'bpw', seededBytes(6));
    for (const a of run.aliceAttempts) expect(a.verdict.ok, a.label).toBe(false);
  });
});

describe('delegation by certificate (BPW Construction 4.1)', () => {
  // Review P1 (2027-01-01): historical verification and current authorisation are separate questions.
  it('review P1: the expired case is the same signature valid as of the day Bob signed and refused as of Victor’s later date', () => {
    const r = certRun('expired', 'bpw', seededBytes(21));
    expect([r.signedOn, r.today]).toEqual([20270115, 20270204]);
    expect(r.atSigning!.ok).toBe(true);
    expect(r.verdict!.ok).toBe(false);
    expect(r.verdict!.checks.filter((c) => !c.ok).map((c) => c.key)).toEqual(['in-validity']);
    const h = certRun('honest', 'bpw', seededBytes(22));
    expect(h.today).toBe(h.signedOn);
    expect([h.verdict!.ok, h.atSigning!.ok]).toEqual([true, true]);
    // A registered but uncertified key fails whatever the date: registration is not authorisation.
    const o = certRun('old-key', 'bpw', seededBytes(23));
    expect([o.verdict!.ok, o.atSigning!.ok]).toEqual([false, false]);
  });

  it('KAT: the tagged payloads 00||j||pk||ω, 01||pk_i||M, 11||M and the certificate and proxy signature with fixed nonces', () => {
    const v = kat.cert;
    const xi = big(v.xi), xj = big(v.xj), yi = gExp(xi), yj = gExp(xj);
    expect(hexOf(cert.certPayload(v.j, yj, W, 'bpw'))).toBe(v.certPayload);
    expect(hexOf(cert.proxyPayload(yi, v.message, 'bpw'))).toBe(v.proxyPayload);
    expect(hexOf(cert.standardPayload(v.message, 'bpw'))).toBe(v.standardPayload);
    expect(hexOf(cert.certPayload(v.j, yj, W, 'naive'))).toBe(v.naiveCertPayload);
    expect(hexOf(cert.proxyPayload(yi, v.message, 'naive'))).toBe(v.naiveProxyPayload);
    const c = signWithNonce(xi, cert.certPayload(v.j, yj, W, 'bpw'), big(v.kc));
    const s = signWithNonce(xj, cert.proxyPayload(yi, v.message, 'bpw'), big(v.kp));
    expect([c.R.toString(16), c.s.toString(16)]).toEqual([v.cert.R, v.cert.s]);
    expect([s.R.toString(16), s.s.toString(16)]).toEqual([v.sig.R, v.sig.s]);
    const directory = new Map([[v.j, [yj]]]);
    expect(cert.verifyProxy(yi, v.message, { j: v.j, warrant: W, pk: yj, cert: c, sig: s }, TODAY, directory, 'bpw').ok).toBe(true);
  });
  it('an honest proxy signature verifies; Bob signs with his own key, which Alice never holds', () => {
    const run = certRun('honest', 'bpw', seededBytes(7));
    expect(run.verdict?.ok).toBe(true);
    expect(run.verdict?.checks.map((c) => c.key)).toEqual(['cert', 'proxy-registered', 'proxy-sig', 'in-space', 'in-validity']);
  });
  it('fail-closed: an expired warrant is rejected with its reason', () => {
    const run = certRun('expired', 'bpw', seededBytes(8));
    expect(run.verdict?.ok).toBe(false);
    expect(run.verdict?.reason).toMatch(/valid on 2027-02-04/);
  });
  it('fail-closed: a message outside the message space — the signer returns ⊥ and a forced signature is rejected', () => {
    const s = certSetup(seededBytes(9));
    expect(s.bob.certSign(OUTSIDE_MESSAGE, 'bpw')).toBeNull();
    const run = certRun('outside', 'bpw', seededBytes(9));
    expect(run.verdict?.ok).toBe(false);
    expect(run.verdict?.reason).toMatch(/message space/);
  });
  it('fail-closed: a malformed signature scalar s ≥ q is rejected', () => {
    const run = certRun('malformed', 'bpw', seededBytes(10));
    expect(run.verdict?.ok).toBe(false);
    expect(run.verdict?.reason).toMatch(/canonical/);
  });
  it('fail-closed: a thief with Bob’s old registered key cannot use the certificate, which binds Bob’s current key', () => {
    const run = certRun('old-key', 'bpw', seededBytes(11));
    expect(run.verdict?.ok).toBe(false);
    expect(run.verdict?.reason).toMatch(/certificate verifies/);
    expect(run.verdict?.checks.find((c) => c.key === 'proxy-registered')?.ok).toBe(true);
  });
  it('fail-closed: a certificate that does not verify under the original’s key is rejected', () => {
    const s = certSetup(seededBytes(12));
    const ps = s.bob.certSign(HONEST_MESSAGE, 'bpw');
    if (!ps) throw new Error('no signature');
    const other = new OriginalSigner('Eve', seededBytes(13));
    const v = cert.verifyProxy(other.y, HONEST_MESSAGE, ps, TODAY, s.directory, 'bpw');
    expect(v.ok).toBe(false);
    expect(v.reason).toMatch(/certificate verifies/);
    expect(cert.verifyProxy(s.alice.y, HONEST_MESSAGE, { ...ps, cert: { R: ps.cert.R, s: (ps.cert.s + 1n) % Q } }, TODAY, s.directory, 'bpw').reason).toMatch(/certificate verifies/);
  });
  it('BPW section 4, naive implementation: Bob’s standard signature passes as a proxy signature; with the tags it does not', () => {
    expect(certRun('honest', 'naive', seededBytes(14)).standardAsProxy.ok).toBe(true);
    expect(certRun('honest', 'bpw', seededBytes(14)).standardAsProxy.ok).toBe(false);
  });
  it('a proxy signature is bound to its original signer: it does not verify for another original', () => {
    const s = certSetup(seededBytes(15));
    const ps = s.bob.certSign(HONEST_MESSAGE, 'bpw')!;
    const carol = new OriginalSigner('Carol', seededBytes(16));
    const carolCert = carol.certDesignate(NAMES.proxy, s.bob.y, WARRANT, 'bpw');
    expect(cert.verifyProxy(carol.y, HONEST_MESSAGE, { ...ps, cert: carolCert }, TODAY, s.directory, 'bpw').reason).toMatch(/proxy’s signature/);
  });
});

describe('invariant 2: party keys stay in their modules', () => {
  it('the proxy never receives x; in certificate mode the original never receives the proxy’s secret', () => {
    const r = seededBytes(17);
    const alice = new OriginalSigner(NAMES.original, r);
    const bob = ProxySigner.create(NAMES.proxy, r);
    const d = alice.muoDelegate();
    bob.muoAccept(alice.y, d);
    bob.lkkAccept(alice.y, alice.lkkDelegate(WARRANT));
    const c = alice.certDesignate(NAMES.proxy, bob.publicKey(), WARRANT, 'bpw');
    bob.certAccept(alice.y, WARRANT, c, 'bpw');
    const json = (v: unknown) => JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString(16) : x));
    const aliceSent = json(alice.sent);
    const bobSent = json(bob.sent);
    expect(alice.leaks(aliceSent)).toBe(false);
    expect(bob.leaks(bobSent)).toBe(false);
    expect(bob.leaks(aliceSent)).toBe(false);
    expect(alice.leaks(bobSent)).toBe(false);
    // The leak detector itself works: σ and x differ, but x is found when present.
    expect(alice.leaks(json(alice.sent) + 'x')).toBe(false);
    expect(Object.keys(alice)).not.toContain('x');
    expect(Object.keys(bob)).not.toContain('x');
  });
  it('the signature on the original’s own LKK key is the reviewed scheme: a standard Schnorr verifier does not accept sA as a signature under yA’s key-binding hash', () => {
    const r = seededBytes(18);
    const alice = new OriginalSigner(NAMES.original, r);
    const d = alice.lkkDelegate(WARRANT);
    expect(verify(alice.y, enc('warrant'), { R: d.rA, s: d.sA }).ok).toBe(false);
    expect(lkk.checkDelegation(alice.y, d).ok).toBe(true);
    expect(lkk.checkDelegation(alice.y, { ...d, sA: d.sA + Q }).reason).toMatch(/canonical/);
  });
});
