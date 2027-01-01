/**
 * Sanitizable signatures — Ateniese, Chou, de Medeiros, Tsudik, ESORICS 2005, section 4.2, with the
 * AdM chameleon hash of section 4.3 and the Schnorr signature of group/schnorr.ts as s(·).
 *
 *   σ = s_sk(ID || t || pk_sanit || m̄_1 || … || m̄_t),
 *   m̄_i = CH_pksanit(ID || i || m_i, r_i) for a block the signer marked mutable, otherwise m_i || i.
 *
 * Encodings: the signed payload is lp("sanitizable") || lp(ID) || u32be(t) || lp(pk_sanit) and then,
 * for each block, lp(0x01 || 32-byte CH value) if mutable or lp(0x00 || u32be(i) || UTF-8 m_i) if fixed.
 * The chameleon-hash input for block i is lp(ID) || u32be(i) || UTF-8 m_i. The leading 0x01/0x00
 * type byte is this lab's, so a fixed block can never be read as a hash value.
 *
 * Weak transparency only (ACdMT section 3): the verifier sees which blocks are mutable. Accountability
 * (section 4.2): the signer shows a judge its original opening of the same hash value; only the
 * sanitizer could have produced a second one.
 */
import { concat, enc, lp, u32be } from '../group/bytes';
import { check, verdictOf, type CheckRow, type Verdict } from '../group/checks';
import { elementBytes, scalarBytes } from '../group/group';
import { sign, verify, type Signature } from '../group/schnorr';
import { admCollide, admHash, admRandom, type AdmOpening } from './chameleon';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export interface Block {
  readonly text: string;
  readonly mutable: boolean;
}
export interface SanitizableSignature {
  readonly id: string;
  readonly sig: Signature;
  /** One opening per block; null for fixed blocks. */
  readonly openings: readonly (AdmOpening | null)[];
}

export const chInput = (id: string, i: number, text: string): Uint8Array => concat(lp(enc(id)), u32be(i), enc(text));

/** The signed payload, or null if a mutable block's opening is missing or malformed. */
export function payload(id: string, pkSanit: bigint, blocks: readonly Block[], openings: readonly (AdmOpening | null)[]): Uint8Array | null {
  const parts: Uint8Array[] = [lp(enc('sanitizable')), lp(enc(id)), u32be(blocks.length), lp(elementBytes(pkSanit))];
  for (const [i, b] of blocks.entries()) {
    if (b.mutable) {
      const r = openings[i];
      const c = r ? admHash(pkSanit, chInput(id, i, b.text), r) : null;
      if (c === null) return null;
      parts.push(lp(concat(Uint8Array.of(1), scalarBytes(c))));
    } else {
      parts.push(lp(concat(Uint8Array.of(0), u32be(i), enc(b.text))));
    }
  }
  return concat(...parts);
}

export function signDoc(sk: bigint, pkSanit: bigint, id: string, blocks: readonly Block[], random: RandomBytes = DEFAULT_BYTES): SanitizableSignature {
  const openings = blocks.map((b) => (b.mutable ? admRandom(random) : null));
  const body = payload(id, pkSanit, blocks, openings);
  if (!body) throw new Error('unreachable: fresh openings are well formed');
  return { id, sig: sign(sk, body, random), openings };
}

export function verifyDoc(pkSign: bigint, pkSanit: bigint, blocks: readonly Block[], s: SanitizableSignature): Verdict {
  const body = blocks.length === s.openings.length ? payload(s.id, pkSanit, blocks, s.openings) : null;
  const rows: CheckRow[] = [check('openings', body !== null, 'every mutable block comes with a well-formed chameleon-hash opening')];
  const v = body ? verify(pkSign, body, s.sig, 'the signer’s key') : null;
  rows.push(check('signature', v !== null && v.ok, `the signer’s signature verifies over the fixed blocks and the chameleon hashes${v && !v.ok ? ` (${v.reason})` : ''}`));
  return verdictOf(rows);
}

/** The sanitizer replaces block i (which must be mutable) using its trapdoor; the signature is untouched. */
export function sanitize(xSanit: bigint, pkSanit: bigint, blocks: readonly Block[], s: SanitizableSignature, i: number, text: string, random: RandomBytes = DEFAULT_BYTES): { blocks: Block[]; sig: SanitizableSignature } {
  const r = s.openings[i];
  if (!blocks[i]?.mutable || !r) throw new Error('Only a block the signer marked mutable can be sanitized.');
  const C = admHash(pkSanit, chInput(s.id, i, blocks[i].text), r);
  if (C === null) throw new Error('The block’s opening is malformed.');
  const opening = admCollide(xSanit, C, chInput(s.id, i, text), random);
  const next = blocks.map((b, k) => (k === i ? { ...b, text } : b));
  return { blocks: next, sig: { ...s, openings: s.openings.map((o, k) => (k === i ? opening : o)) } };
}

/**
 * The judge (ACdMT section 4.2): the signer presents its original block and opening, the disputed
 * document presents another. Two different messages opening to one hash value mean the sanitizer
 * changed the block — nobody else can find such a pair.
 */
export function judge(pkSanit: bigint, id: string, i: number, original: { text: string; opening: AdmOpening }, disputed: { text: string; opening: AdmOpening }): { sanitized: boolean; checks: CheckRow[] } {
  const a = admHash(pkSanit, chInput(id, i, original.text), original.opening);
  const b = admHash(pkSanit, chInput(id, i, disputed.text), disputed.opening);
  const differ = original.text !== disputed.text;
  const same = a !== null && a === b;
  return {
    sanitized: differ && same,
    checks: [
      check('texts-differ', differ, 'the two versions of the block differ'),
      check('same-hash', same, 'both open the same chameleon-hash value'),
    ],
  };
}
