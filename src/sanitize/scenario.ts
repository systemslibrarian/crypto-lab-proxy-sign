/** Exhibit 07's experiment: sign, sanitize (or tamper), verify, go to the judge; and the KR hash for contrast. */
import { gExp, scalarFrom } from '../group/group';
import type { Verdict } from '../group/checks';
import { krCollide, krExtract, krHash } from './chameleon';
import { chInput, judge, sanitize, signDoc, verifyDoc, type Block, type SanitizableSignature } from './sanitizable';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export const DOC_ID = 'record-7';
export const DOC_TEXTS = ['Patient: J. Doe, record 7', 'Diagnosis: influenza', 'Prescribed: rest and fluids', 'Insurer note: claim 2211 approved'] as const;
export const DEFAULT_MUTABLE = [false, true, false, true] as const;

export interface SanitizeRun {
  readonly pkSign: bigint;
  readonly pkSanit: bigint;
  readonly original: Block[];
  readonly signature: SanitizableSignature;
  readonly originalVerdict: Verdict;
  /** What the sanitizer (or, for a fixed block, an outsider) produced, and Victor's verdict on it. */
  readonly changed: Block[];
  readonly changedSignature: SanitizableSignature;
  readonly changedVerdict: Verdict;
  readonly bySanitizer: boolean;
  readonly target: number;
  readonly judge: ReturnType<typeof judge> | null;
  /** Krawczyk–Rabin instead: one sanitization, and the signer recovers the sanitizer's trapdoor. */
  readonly kr: { recovered: bigint; matches: boolean } | null;
}

export function sanitizeRun(mutable: readonly boolean[], target: number, text: string, random: RandomBytes = DEFAULT_BYTES): SanitizeRun {
  const sk = scalarFrom(random(64));
  const xs = scalarFrom(random(64));
  const pkSign = gExp(sk);
  const pkSanit = gExp(xs);
  const original: Block[] = DOC_TEXTS.map((t, i) => ({ text: t, mutable: mutable[i] ?? false }));
  const signature = signDoc(sk, pkSanit, DOC_ID, original, random);
  const bySanitizer = original[target].mutable;
  let changed: Block[];
  let changedSignature: SanitizableSignature;
  if (bySanitizer) {
    const out = sanitize(xs, pkSanit, original, signature, target, text, random);
    changed = out.blocks;
    changedSignature = out.sig;
  } else {
    // A fixed block has no chameleon hash, so nobody — not even the sanitizer — has anything to collide.
    changed = original.map((b, i) => (i === target ? { ...b, text } : b));
    changedSignature = signature;
  }
  const j = bySanitizer
    ? judge(pkSanit, DOC_ID, target, { text: original[target].text, opening: signature.openings[target]! }, { text: changed[target].text, opening: changedSignature.openings[target]! })
    : null;
  let kr: SanitizeRun['kr'] = null;
  if (bySanitizer && original[target].text !== text) {
    const m1 = chInput(DOC_ID, target, original[target].text);
    const m2 = chInput(DOC_ID, target, text);
    const r = scalarFrom(random(64));
    const r2 = krCollide(xs, m1, r, m2);
    const sameValue = krHash(pkSanit, m1, r) === krHash(pkSanit, m2, r2);
    const recovered = krExtract(m1, r, m2, r2);
    kr = { recovered, matches: sameValue && gExp(recovered) === pkSanit };
  }
  return { pkSign, pkSanit, original, signature, originalVerdict: verifyDoc(pkSign, pkSanit, original, signature), changed, changedSignature, changedVerdict: verifyDoc(pkSign, pkSanit, changed, changedSignature), bySanitizer, target, judge: j, kr };
}
