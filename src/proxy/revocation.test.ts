import { describe, expect, it } from 'vitest';
import kat from '../kat/derived-vectors.json';
import * as cert from './cert';
import * as rev from './revocation';
import { gExp } from '../group/group';
import { hexOf } from '../group/bytes';
import { keygen, signWithNonce } from '../group/schnorr';
import { OriginalSigner } from '../parties/original';
import { ProxySigner } from '../parties/proxy';
import { TimeStampAuthority } from '../parties/tsa';
import { CHECKED_ON, HONEST_MESSAGE, NAMES, REVOKED_ON, SIGNED_LATE, TODAY, WARRANT, certSetup, revocationRun, type RevCase } from '../parties/scenarios';
import { seededBytes } from '../testing/seeded';

const big = (h: string): bigint => BigInt(`0x${h}`);

/** Alice, Bob and a certificate; Bob's dated signature on `claimedOn`; the directory of keys. */
function world(seed: number, claimedOn = TODAY) {
  const random = seededBytes(seed);
  const s = certSetup(random);
  const ps = s.bob.certSignDated(HONEST_MESSAGE, claimedOn)!;
  return { random, s, ps, id: rev.certId(ps) };
}
const failing = (v: { checks: readonly { key: string; ok: boolean }[] }): string[] => v.checks.filter((c) => !c.ok).map((c) => c.key);

describe('Revocation (lab adaptation over BPW Construction 4.1; RFC 5280 section 3.3, RFC 3161 section 1)', () => {
  it('KAT: the certificate id, the record 10||id||date, the dated payload 01||pk_i||M||date and the time-stamp match the Python-derived vector', () => {
    const c = kat.cert, v = kat.revocation;
    const W = { prefix: c.warrant[0] as string, notBefore: c.warrant[1] as number, notAfter: c.warrant[2] as number };
    const xi = big(c.xi), xj = big(c.xj), yi = gExp(xi), yj = gExp(xj);
    const certificate = { R: big(c.cert.R), s: big(c.cert.s) };
    expect(rev.certId({ j: c.j, pk: yj, warrant: W, cert: certificate })).toBe(v.certId);
    expect(hexOf(rev.revocationPayload(v.certId, v.revokedOn))).toBe(v.payload);
    const record = signWithNonce(xi, rev.revocationPayload(v.certId, v.revokedOn), big(v.k));
    expect([record.R.toString(16), record.s.toString(16)]).toEqual([v.record.R, v.record.s]);
    expect(rev.verifyRevocation(yi, { certId: v.certId, revokedOn: v.revokedOn, sig: record }).ok).toBe(true);
    expect(hexOf(rev.datedPayload(yi, c.message, v.claimedOn))).toBe(v.datedPayload);
    const sig = signWithNonce(xj, rev.datedPayload(yi, c.message, v.claimedOn), big(v.kd));
    expect([sig.R.toString(16), sig.s.toString(16)]).toEqual([v.datedSig.R, v.datedSig.s]);
    const ps = { j: c.j, warrant: W, pk: yj, cert: certificate, sig, claimedOn: v.claimedOn };
    expect(hexOf(rev.imprint(yi, c.message, ps))).toBe(v.imprint);
    expect(hexOf(rev.timeStampPayload(rev.imprint(yi, c.message, ps), v.stampTime))).toBe(v.stampPayload);
    const stamp = signWithNonce(big(v.xt), rev.timeStampPayload(rev.imprint(yi, c.message, ps), v.stampTime), big(v.kt));
    expect([stamp.R.toString(16), stamp.s.toString(16)]).toEqual([v.stamp.R, v.stamp.s]);
  });

  it('a revocation Alice signed withdraws the certificate from its date on, inclusive', () => {
    const { s, ps, id } = world(41);
    const records = [s.alice.revoke(id, REVOKED_ON)];
    const seen = rev.recordsSeen(s.alice.y, id, records);
    expect(seen[0].verdict.ok).toBe(true);
    expect(rev.verifyAsOf(s.alice.y, HONEST_MESSAGE, ps, 20270119, s.directory, seen).ok).toBe(true);
    const onTheDay = rev.verifyAsOf(s.alice.y, HONEST_MESSAGE, ps, 20270120, s.directory, seen);
    expect(failing(onTheDay)).toEqual(['not-revoked']);
    expect(onTheDay.reason).toContain('the certificate is revoked on 2027-01-20: Alice revoked it from 2027-01-20');
  });

  it('fail-closed: a forged revocation — signed by Mallory, or by Bob — is refused and revokes nothing', () => {
    const { random, s, ps, id } = world(42);
    const mallory = keygen(random);
    const forged = rev.revoke(mallory.x, id, 20270110, random);
    const m = rev.lifecycle(s.alice.y, HONEST_MESSAGE, ps, CHECKED_ON, s.directory, [forged]);
    expect(m.seen[0].verdict.ok).toBe(false);
    expect(failing(m.seen[0].verdict)).toEqual(['equation']);
    expect([m.then.ok, m.now.ok]).toEqual([true, true]);
    // Bob revoking his own certificate is not Alice revoking it either.
    const bobRecord = { certId: id, revokedOn: 20270110, sig: s.bob.signProxyPayload(s.alice.y, 'x', 'bpw') };
    const b = rev.lifecycle(s.alice.y, HONEST_MESSAGE, ps, CHECKED_ON, s.directory, [bobRecord]);
    expect([b.seen[0].verdict.ok, b.then.ok, b.now.ok]).toEqual([false, true, true]);
  });

  it('fail-closed: Alice’s record with its date moved earlier after she signed is refused', () => {
    const { s, ps, id } = world(43);
    const genuine = s.alice.revoke(id, REVOKED_ON);
    const moved = { ...genuine, revokedOn: 20270110 };
    const r = rev.lifecycle(s.alice.y, HONEST_MESSAGE, ps, CHECKED_ON, s.directory, [moved]);
    expect(r.seen[0].verdict.ok).toBe(false);
    expect([r.then.ok, r.now.ok]).toEqual([true, true]);
    // The same record under its true date does revoke, as of Victor's date.
    const t = rev.lifecycle(s.alice.y, HONEST_MESSAGE, ps, CHECKED_ON, s.directory, [genuine]);
    expect([t.then.ok, t.now.ok]).toEqual([true, false]);
  });

  it('fail-closed: a record naming another certificate does not revoke this one', () => {
    const { random, s, ps, id } = world(44);
    const carol = ProxySigner.create('Carol', random);
    const other = rev.certId({ j: 'Carol', pk: carol.y, warrant: WARRANT, cert: s.alice.certDesignate('Carol', carol.y, WARRANT, 'bpw') });
    expect(other).not.toBe(id);
    const r = rev.lifecycle(s.alice.y, HONEST_MESSAGE, ps, CHECKED_ON, s.directory, [s.alice.revoke(other, REVOKED_ON)]);
    expect(r.seen[0].verdict.ok).toBe(true);
    expect(r.seen[0].thisCert).toBe(false);
    expect([r.then.ok, r.now.ok]).toEqual([true, true]);
  });

  it('fail-closed: the claimed date is signed — a signature re-dated after Bob made it fails', () => {
    const { s, ps } = world(45, SIGNED_LATE);
    const redated = { ...ps, claimedOn: TODAY };
    const v = rev.verifyAsOf(s.alice.y, HONEST_MESSAGE, redated, TODAY, s.directory, []);
    expect(failing(v)).toEqual(['proxy-sig']);
  });

  it('negative claim: a backdated signature passes question 1 with every check green, and question 2 refuses it', () => {
    const r = revocationRun('backdated', seededBytes(46));
    expect(r.actuallySignedOn).toBe(SIGNED_LATE);
    expect(r.ps.claimedOn).toBe(TODAY);
    expect(r.actuallySignedOn).toBeGreaterThan(REVOKED_ON);
    expect(r.result.signedAtSource).toBe('claimed');
    expect(r.result.then.ok).toBe(true);
    expect(r.result.then.checks.every((c) => c.ok && c.enforced)).toBe(true);
    expect(r.result.then.checks.map((c) => c.key)).toContain('not-revoked');
    expect(failing(r.result.now)).toEqual(['not-revoked']);
  });

  it('a trusted time-stamp stops the backdating; a missing time-stamp, or one Bob makes himself, fails question 1', () => {
    const r = revocationRun('backdated-stamped', seededBytes(47));
    expect(r.token!.time).toBe(SIGNED_LATE);
    expect([r.result.signedAtSource, r.result.signedAt]).toEqual(['time-stamp', SIGNED_LATE]);
    expect(failing(r.result.then)).toEqual(['not-revoked']);
    expect(r.result.now.ok).toBe(false);
    const { random, s, ps, id } = world(48);
    const records = [s.alice.revoke(id, REVOKED_ON)];
    const tsa = new TimeStampAuthority(random);
    const honest = rev.lifecycle(s.alice.y, HONEST_MESSAGE, ps, CHECKED_ON, s.directory, records, { key: tsa.y, token: tsa.stamp(rev.imprint(s.alice.y, HONEST_MESSAGE, ps), TODAY) });
    expect([honest.then.ok, honest.now.ok]).toEqual([true, false]);
    const none = rev.lifecycle(s.alice.y, HONEST_MESSAGE, ps, CHECKED_ON, s.directory, records, { key: tsa.y, token: null });
    expect(failing(none.then)).toEqual(['time-stamp']);
    const bobs = keygen(random);
    const selfMade = rev.timeStamp(bobs.x, rev.imprint(s.alice.y, HONEST_MESSAGE, ps), TODAY, random);
    const self = rev.lifecycle(s.alice.y, HONEST_MESSAGE, ps, CHECKED_ON, s.directory, records, { key: tsa.y, token: selfMade });
    expect(failing(self.then)).toEqual(['time-stamp']);
    // A genuine stamp on a different signature does not cover this one.
    const other = s.bob.certSignDated(HONEST_MESSAGE, TODAY)!;
    const moved = rev.lifecycle(s.alice.y, HONEST_MESSAGE, ps, CHECKED_ON, s.directory, records, { key: tsa.y, token: tsa.stamp(rev.imprint(s.alice.y, HONEST_MESSAGE, other), TODAY) });
    expect(failing(moved.then)).toEqual(['time-stamp']);
  });

  it('every case on the page: question 1 and question 2, as the timeline says they must come out', () => {
    // Typed from the dates: signed 01-15 or 01-22, revoked from 01-20, checked 01-25, window 01-01..01-31.
    const expected: Record<RevCase, [boolean, boolean]> = {
      'in-force': [true, true],
      'revoked-later': [true, false],
      'signed-after': [false, false],
      backdated: [true, false],
      'backdated-stamped': [false, false],
      'forged-revocation': [true, true],
    };
    for (const [c, [then, now]] of Object.entries(expected) as [RevCase, [boolean, boolean]][]) {
      const r = revocationRun(c, seededBytes(50));
      expect([r.result.then.ok, r.result.now.ok], c).toEqual([then, now]);
      if (!now) expect(failing(r.result.now), c).toEqual(['not-revoked']);
      expect(r.today).toBe(CHECKED_ON);
    }
    const f = revocationRun('forged-revocation', seededBytes(51));
    expect(f.posted.map((p) => p.by)).toEqual([NAMES.thief]);
    expect(f.result.seen[0].verdict.ok).toBe(false);
  });

  it('invariant: Alice’s revocation and the time-stamp authority send nothing secret', () => {
    const random = seededBytes(52);
    const alice = new OriginalSigner(NAMES.original, random);
    const bob = ProxySigner.create(NAMES.proxy, random);
    const c = alice.certDesignate(NAMES.proxy, bob.y, WARRANT, 'bpw');
    alice.revoke(rev.certId({ j: NAMES.proxy, pk: bob.y, warrant: WARRANT, cert: c }), REVOKED_ON);
    const text = JSON.stringify(alice.sent, (_k, v) => (typeof v === 'bigint' ? v.toString(16) : v));
    expect(alice.leaks(text)).toBe(false);
    expect(cert.verifyCertOnly(alice.y, NAMES.proxy, bob.y, WARRANT, c, 'bpw').ok).toBe(true);
  });
});
