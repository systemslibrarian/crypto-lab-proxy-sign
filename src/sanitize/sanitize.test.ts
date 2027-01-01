import { describe, expect, it } from 'vitest';
import kat from '../kat/derived-vectors.json';
import { admCollide, admHash, krCollide, krExtract, krHash } from './chameleon';
import { chInput, judge, sanitize, signDoc, verifyDoc, type Block } from './sanitizable';
import { gExp, scalarFrom, Q } from '../group/group';
import { fromHex } from '../group/bytes';
import { seededBytes } from '../testing/seeded';

const big = (h: string): bigint => BigInt(`0x${h}`);
const DOC: Block[] = [
  { text: 'Patient: J. Doe, record 7', mutable: false },
  { text: 'Diagnosis: influenza', mutable: true },
  { text: 'Prescribed: rest and fluids', mutable: false },
];

describe('chameleon hashes', () => {
  it('KAT: the AdM hash value and the trapdoor collision (fixed ρ, δ, k′) match the derived vector', () => {
    const v = kat.adm;
    const y = gExp(big(v.x));
    const C = admHash(y, fromHex(v.m1), { rho: big(v.rho), delta: big(v.delta) });
    expect(C?.toString(16)).toBe(v.C);
    expect(admHash(y, fromHex(v.m2), { rho: big(v.rho2), delta: big(v.delta2) })?.toString(16)).toBe(v.C);
    expect(chInput('doc-7', 1, 'Diagnosis: influenza')).toEqual(fromHex(v.m1));
  });
  it('AdM: the trapdoor holder finds collisions; a wrong trapdoor does not', () => {
    const r = seededBytes(1);
    const x = scalarFrom(r(64));
    const y = gExp(x);
    const m1 = chInput('d', 0, 'a'), m2 = chInput('d', 0, 'b');
    const C = admHash(y, m1, { rho: 5n, delta: 7n })!;
    expect(admHash(y, m2, admCollide(x, C, m2, r))).toBe(C);
    expect(admHash(y, m2, admCollide(x + 1n, C, m2, r))).not.toBe(C);
    expect(admHash(y, m1, { rho: Q, delta: 1n })).toBeNull();
  });
  it('KAT: Krawczyk–Rabin value, collision, and key exposure — two openings give the trapdoor x', () => {
    const v = kat.kr;
    const x = big(v.x);
    const y = gExp(x);
    expect(krHash(y, fromHex(v.m1), big(v.r)).toString(16)).toBe(v.value);
    const r2 = krCollide(x, fromHex(v.m1), big(v.r), fromHex(v.m2));
    expect(r2.toString(16)).toBe(v.r2);
    expect(krHash(y, fromHex(v.m2), r2)).toBe(krHash(y, fromHex(v.m1), big(v.r)));
    expect(krExtract(fromHex(v.m1), big(v.r), fromHex(v.m2), r2)).toBe(x);
  });
});

describe('sanitizable signatures (ACdMT ESORICS 2005, section 4)', () => {
  it('sign, sanitize a mutable block: the sanitized document verifies, with the signature value unchanged', () => {
    const r = seededBytes(2);
    const sk = scalarFrom(r(64)), xs = scalarFrom(r(64));
    const pk = gExp(sk), ys = gExp(xs);
    const s = signDoc(sk, ys, 'doc-7', DOC, r);
    expect(verifyDoc(pk, ys, DOC, s).ok).toBe(true);
    const out = sanitize(xs, ys, DOC, s, 1, 'Diagnosis: [withheld]', r);
    expect(verifyDoc(pk, ys, out.blocks, out.sig).ok).toBe(true);
    expect(out.sig.sig).toEqual(s.sig);
    expect(out.sig.openings[1]).not.toEqual(s.openings[1]);
  });
  it('immutability: a changed fixed block fails; a changed mutable block without the trapdoor fails', () => {
    const r = seededBytes(3);
    const sk = scalarFrom(r(64)), xs = scalarFrom(r(64));
    const pk = gExp(sk), ys = gExp(xs);
    const s = signDoc(sk, ys, 'doc-7', DOC, r);
    const fixedChanged = DOC.map((b, i) => (i === 2 ? { ...b, text: 'Prescribed: opioids' } : b));
    expect(verifyDoc(pk, ys, fixedChanged, s).reason).toMatch(/signature verifies/);
    const mutableChanged = DOC.map((b, i) => (i === 1 ? { ...b, text: 'Diagnosis: [withheld]' } : b));
    expect(verifyDoc(pk, ys, mutableChanged, s).ok).toBe(false);
    expect(() => sanitize(xs, ys, DOC, s, 0, 'Patient: someone else', r)).toThrow(/mutable/);
    expect(verifyDoc(pk, ys, DOC, { ...s, openings: [null, null, null] }).reason).toMatch(/opening/);
    expect(verifyDoc(pk, gExp(xs + 1n), DOC, s).ok).toBe(false);
  });
  it('accountability: the judge sees two openings of one value and names the sanitizer; identical texts prove nothing', () => {
    const r = seededBytes(4);
    const sk = scalarFrom(r(64)), xs = scalarFrom(r(64));
    const ys = gExp(xs);
    const s = signDoc(sk, ys, 'doc-7', DOC, r);
    const out = sanitize(xs, ys, DOC, s, 1, 'Diagnosis: [withheld]', r);
    const j = judge(ys, 'doc-7', 1, { text: DOC[1].text, opening: s.openings[1]! }, { text: out.blocks[1].text, opening: out.sig.openings[1]! });
    expect(j.sanitized).toBe(true);
    expect(judge(ys, 'doc-7', 1, { text: DOC[1].text, opening: s.openings[1]! }, { text: DOC[1].text, opening: s.openings[1]! }).sanitized).toBe(false);
    expect(judge(ys, 'doc-7', 1, { text: DOC[1].text, opening: s.openings[1]! }, { text: 'Diagnosis: x', opening: s.openings[1]! }).sanitized).toBe(false);
  });
});
