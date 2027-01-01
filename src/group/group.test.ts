import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import rfc from './rfc5114-vectors.json';
import kat from '../kat/derived-vectors.json';
import { G, P, Q, gExp, hashToScalar, inSubgroup, modInv, modPow, scalarFrom } from './group';
import { bytesInt, enc, fromHex, hexOf } from './bytes';
import { sha256Bytes } from './sha256';
import { challenge, sign, signWithNonce, verify } from './schnorr';
import { seededBytes } from '../testing/seeded';

const big = (h: string): bigint => BigInt(`0x${h}`);

describe('the group: RFC 5114 section 2.3 and its Appendix A.3 test data', () => {
  it('RFC 5114 A.3 KAT: yA = g^xA, yB = g^xB and Z = yB^xA = yA^xB (2048-bit values)', () => {
    expect(modPow(G, big(rfc.xA))).toBe(big(rfc.yA));
    expect(modPow(G, big(rfc.xB))).toBe(big(rfc.yB));
    expect(modPow(big(rfc.yB), big(rfc.xA))).toBe(big(rfc.Z));
    expect(modPow(big(rfc.yA), big(rfc.xB))).toBe(big(rfc.Z));
  });
  it('the parameters: q divides p − 1, g has order q, |p| = 2048 and |q| = 256 bits', () => {
    expect((P - 1n) % Q).toBe(0n);
    expect(modPow(G, Q)).toBe(1n);
    expect(G).not.toBe(1n);
    expect(P.toString(2)).toHaveLength(2048);
    expect(Q.toString(2)).toHaveLength(256);
  });
  it('subgroup membership: g^k is in, 0, 1, p − 1 (order 2) and p are out', () => {
    expect(inSubgroup(gExp(12345n))).toBe(true);
    for (const bad of [0n, 1n, P - 1n, P, P + 4n]) expect(inSubgroup(bad), String(bad)).toBe(false);
  });
  it('modInv and scalarFrom: x·x^-1 = 1, and 64 bytes map into [1, q−1]', () => {
    const x = 0xdeadbeefn;
    expect((x * modInv(x, Q)) % Q).toBe(1n);
    expect(scalarFrom(new Uint8Array(64))).toBe(1n);
    expect(scalarFrom(new Uint8Array(64).fill(255)) < Q).toBe(true);
    expect(() => scalarFrom(new Uint8Array(32))).toThrow();
  });
  it('SHA-256 matches node:crypto on inputs of 0 to 300 bytes (more than four blocks)', () => {
    for (let n = 0; n <= 300; n += 7) {
      const b = Uint8Array.from({ length: n }, (_, i) => (i * 31 + n) & 255);
      expect(hexOf(sha256Bytes(b))).toBe(createHash('sha256').update(b).digest('hex'));
    }
  });
  it('hash to scalar: the derived vectors (independent Python) and the documented 512-bit reduction', () => {
    expect(hashToScalar('schnorr', '', 'abc').toString(16)).toBe(kat.hash[0].value);
    expect(hashToScalar('lkk-warrant', 'x'.repeat(200)).toString(16)).toBe(kat.hash[1].value);
    // Rebuild the documented construction with node:crypto.
    const lp = (b: Buffer) => Buffer.concat([Buffer.from([0, 0, (b.length >> 8) & 255, b.length & 255]), b]);
    const input = Buffer.concat([lp(Buffer.from('crypto-lab-proxy-sign/v1')), lp(Buffer.from('schnorr')), lp(Buffer.from('')), lp(Buffer.from('abc'))]);
    const d = Buffer.concat([createHash('sha256').update(Buffer.concat([Buffer.from([0]), input])).digest(), createHash('sha256').update(Buffer.concat([Buffer.from([1]), input])).digest()]);
    expect(bytesInt(new Uint8Array(d)) % Q).toBe(hashToScalar('schnorr', '', 'abc'));
  });
});

describe('Schnorr signatures', () => {
  it('KAT: the derived Schnorr vector (fixed x and k) — y, e, R and s', () => {
    const s = kat.schnorr;
    expect(gExp(big(s.x)).toString(16)).toBe(s.y);
    const sig = signWithNonce(big(s.x), enc(s.message), big(s.k));
    expect(sig.R.toString(16)).toBe(s.R);
    expect(sig.s.toString(16)).toBe(s.s);
    expect(challenge(big(s.y), sig.R, enc(s.message)).toString(16)).toBe(s.e);
    expect(verify(big(s.y), enc(s.message), sig).ok).toBe(true);
  });
  it('round trip and rejections: another message, another key, a changed R, s ≥ q', () => {
    const r = seededBytes(1);
    const x = scalarFrom(r(64));
    const y = gExp(x);
    const sig = sign(x, enc('hello'), r);
    expect(verify(y, enc('hello'), sig).ok).toBe(true);
    expect(verify(y, enc('hellp'), sig).ok).toBe(false);
    expect(verify(gExp(x + 1n), enc('hello'), sig).ok).toBe(false);
    expect(verify(y, enc('hello'), { R: (sig.R * G) % P, s: sig.s }).ok).toBe(false);
    const over = verify(y, enc('hello'), { R: sig.R, s: sig.s + Q });
    expect(over.ok).toBe(false);
    expect(over.reason).toMatch(/canonical/);
    expect(verify(y, enc('hello'), { R: P - 1n, s: sig.s }).reason).toMatch(/commitment R/);
  });
  it('fromHex is strict', () => {
    expect(() => fromHex('abc')).toThrow();
    expect(() => fromHex('AB')).toThrow();
    expect(hexOf(fromHex('00ff'))).toBe('00ff');
  });
});
