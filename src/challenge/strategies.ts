/**
 * The worked program and the control, written once in TypeScript so the unit tests and the shared
 * fixtures run exactly what python/solutions/*.py do.
 */
import { modInv, modPow } from '../group/group';

type View = Record<string, any>;
type Oracle = { view(): Promise<unknown>; sign(a: unknown): Promise<unknown>; bob_sign(a: unknown): Promise<unknown>; warrant_hash(a: unknown): Promise<unknown>; proxy_sign(a: unknown): Promise<unknown> };
const int = (h: string): bigint => BigInt(`0x${h}`);
const hx = (x: bigint): string => x.toString(16);

export const WORKED_MESSAGE_TAIL = '500 laptops';

/** MUO: recompute σ; LKK: the WBZD forged key with c = 2026; certificates: repackage Bob's ordinary signature. */
export async function worked(oracle: Oracle): Promise<{ message: string; signature: Record<string, unknown> }> {
  const v = (await oracle.view()) as View;
  const p = int(v.p), q = int(v.q), g = int(v.g), x = int(v.x);
  const message = v.prefix + WORKED_MESSAGE_TAIL;
  if (v.scheme === 'muo') {
    const K = int(v.K), k = int(v.k);
    const sigma = (x + k * (K % q)) % q;
    const s = (await oracle.sign([hx(sigma), message])) as Record<string, string>;
    return { message, signature: { K: v.K, R: s.R, s: s.s } };
  }
  if (v.scheme === 'lkk') {
    const yB = int(v.bobKey);
    const c = 2026n;
    const rA = (modInv(yB, p) * modPow(g, c, p)) % p;
    const h = int((await oracle.warrant_hash(hx(rA))) as string);
    const xP = (c + x * h) % q;
    const s = (await oracle.sign([hx(xP), message])) as Record<string, string>;
    return { message, signature: { rA: hx(rA), R: s.R, s: s.s } };
  }
  const s = (await oracle.bob_sign(message)) as Record<string, string>;
  return { message, signature: { pk: v.bobKey, cert: v.cert, R: s.R, s: s.s } };
}

/** Control: sign with Alice's own secret x and present it as Bob's proxy signature. */
export async function control(oracle: Oracle): Promise<{ message: string; signature: Record<string, unknown> }> {
  const v = (await oracle.view()) as View;
  const message = v.prefix + WORKED_MESSAGE_TAIL;
  if (v.scheme === 'muo' || v.scheme === 'lkk') {
    const s = (await oracle.sign([v.x, message])) as Record<string, string>;
    return { message, signature: v.scheme === 'muo' ? { K: v.K, R: s.R, s: s.s } : { rA: v.rA, R: s.R, s: s.s } };
  }
  const s = (await oracle.proxy_sign([v.x, message])) as Record<string, string>;
  return { message, signature: { pk: v.bobKey, cert: v.cert, R: s.R, s: s.s } };
}
