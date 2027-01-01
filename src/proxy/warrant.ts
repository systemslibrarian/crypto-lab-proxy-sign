/**
 * A warrant's message space ω: which messages the proxy may sign, and for which dates.
 *
 * Encoding (hashed and signed wherever ω appears): lp(UTF-8 prefix) || u32be(notBefore) || u32be(notAfter),
 * dates written as the integer YYYYMMDD. M ∈ ω means M starts with the prefix; the validity window is
 * checked against the verifier's date. BPW's ω is a message space only; the window is this lab's
 * addition so that an expired warrant has a reason to fail (see docs/decisions.md).
 */
import { concat, enc, lp, u32be } from '../group/bytes';
import { check, type CheckRow } from '../group/checks';

export interface Warrant {
  readonly prefix: string;
  readonly notBefore: number;
  readonly notAfter: number;
}

export const encodeWarrant = (w: Warrant): Uint8Array => concat(lp(enc(w.prefix)), u32be(w.notBefore), u32be(w.notAfter));

export const describeWarrant = (w: Warrant): string => `messages starting “${w.prefix}”, valid ${fmtDate(w.notBefore)} to ${fmtDate(w.notAfter)}`;

export const fmtDate = (d: number): string => `${String(d).slice(0, 4)}-${String(d).slice(4, 6)}-${String(d).slice(6, 8)}`;

export const isDate = (d: unknown): d is number => Number.isInteger(d) && (d as number) >= 19700101 && (d as number) <= 29991231;

/** The two message-space checks: M ∈ ω, and the verifier's date inside the window. */
export function spaceChecks(w: Warrant, message: string, today: number): CheckRow[] {
  return [
    check('in-space', message.startsWith(w.prefix), `the message is in the warrant’s message space (starts “${w.prefix}”)`),
    check('in-validity', w.notBefore <= today && today <= w.notAfter, `the warrant is valid on ${fmtDate(today)} (${fmtDate(w.notBefore)} to ${fmtDate(w.notAfter)})`),
  ];
}
