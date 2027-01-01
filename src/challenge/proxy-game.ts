/**
 * The Challenge: you are Alice, the original signer. Make a proxy signature that Victor accepts as
 * Bob's, on a message of your choice — without Bob's help.
 *
 * oracle.view() shows everything Alice legitimately holds: her secret x, her public key, what she sent
 * Bob (the MUO proxy (σ's K and her k), the LKK warrant signature, or the certificate), Bob's public key
 * and the warrant. oracle.bob_sign(message) gets Bob's ORDINARY signature on a document (at most 8).
 * Pure helpers — things Alice could compute herself with the documented encodings — are sign(secret,
 * message), proxy_sign(secret, message), certify(secret, name, key) and warrant_hash(rA).
 * Return {"message": str, "signature": {...}}. You win when Victor's real verifier accepts it as a
 * proxy signature by Bob: under the K Alice issued to Bob (MUO), under Bob's key (LKK), or naming Bob
 * with a key registered to him (certificates).
 *
 * Exact best success: muo 1, lkk 1 (WBZD 2003 section 3.1), cert-naive 1 (BPW section 4), cert 0.
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import * as muo from '../proxy/muo';
import * as lkk from '../proxy/lkk';
import * as cert from '../proxy/cert';
import { bytesInt, enc } from '../group/bytes';
import { G, P, Q, gExp, hashToScalar, scalarFrom } from '../group/group';
import { signWithNonce, type Signature } from '../group/schnorr';
import type { Verdict } from '../group/checks';
import type { Warrant } from '../proxy/warrant';

export const EXERCISES = {
  muo: { label: 'MUO partial delegation', scheme: 'muo' },
  lkk: { label: 'LKK: a signed warrant and Bob’s own key', scheme: 'lkk' },
  'cert-naive': { label: 'Naive delegation by certificate', scheme: 'naive' },
  cert: { label: 'BPW delegation by certificate', scheme: 'bpw' },
} as const satisfies Record<string, { label: string; scheme: string }>;
export type ExerciseId = keyof typeof EXERCISES;

export const GAME_BYTES = 5 * 64;
export const MAX_BOB_SIGNATURES = 8;
export const MAX_HELPER_CALLS = 64;
export const GAME_TODAY = 20270115;
export const GAME_WARRANT: Warrant = { prefix: 'Purchase order: ', notBefore: 20270101, notAfter: 20270131 };
export const PROXY_NAME = 'Bob';

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const HEX_MESSAGE = 'Numbers travel as lowercase hexadecimal strings without 0x, for example format(x, "x").';
export const MESSAGE_MESSAGE = 'A message is a string of at most 200 characters.';
export const BOB_LIMIT_MESSAGE = `Bob signs at most ${MAX_BOB_SIGNATURES} documents in a game.`;
export const HELPER_LIMIT_MESSAGE = `At most ${MAX_HELPER_CALLS} helper calls in a game.`;
export const ARGS_MESSAGE = 'Wrong arguments. view() takes none; bob_sign(message) one; sign(secret, message), proxy_sign(secret, message) two; certify(secret, name, key) three; warrant_hash(rA) one.';
export const SCHEME_MESSAGE = 'That helper does not apply to this exercise.';
export const RETURN_MESSAGE = 'Return {"message": str, "signature": dict} with the fields this exercise’s signature has (see view()["signatureFields"]).';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface ProxyAnswer {
  readonly message: string;
  readonly signature: Readonly<Record<string, string | Readonly<Record<string, string>>>>;
}

const hx = (x: bigint): string => x.toString(16);
const isHex = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{1,520}$/.test(v);
const isMessage = (v: unknown): v is string => typeof v === 'string' && v.length <= 200;
const argList = (a: unknown): unknown[] => (a === undefined ? [] : Array.isArray(a) ? a : [a]);

/** Everything the game draws, from GAME_BYTES bytes: five 64-byte blocks. */
export function gameSecrets(bytes: Uint8Array): { xA: bigint; k: bigint; xB: bigint; kA: bigint; nonceSeed: bigint } {
  const block = (i: number): Uint8Array => bytes.subarray(64 * i, 64 * (i + 1));
  return { xA: scalarFrom(block(0)), k: scalarFrom(block(1)), xB: scalarFrom(block(2)), kA: scalarFrom(block(3)), nonceSeed: bytesInt(block(4)) };
}

/** The fields of each exercise's signature dict. */
export const SIGNATURE_FIELDS: Record<ExerciseId, readonly string[]> = {
  muo: ['K', 'R', 's'],
  lkk: ['rA', 'R', 's'],
  'cert-naive': ['pk', 'cert', 'R', 's'],
  cert: ['pk', 'cert', 'R', 's'],
};

/** Victor's verdict on an answer: the exercise's real verifier, with Bob as the proxy. */
export function judgeAnswer(id: ExerciseId, a: ProxyAnswer, yA: bigint, yB: bigint, issuedK: bigint, directory: cert.Directory): Verdict {
  const s = a.signature as Record<string, string>;
  const sig: Signature = { R: BigInt(`0x${s.R}`), s: BigInt(`0x${s.s}`) };
  if (id === 'muo') {
    const K = BigInt(`0x${s.K}`);
    const v = muo.verifyProxy(yA, a.message, { K, sig });
    return { ...v, ok: v.ok && K === issuedK, reason: v.ok && K !== issuedK ? 'K is not the K Alice issued to Bob, so this is not Bob’s proxy' : v.reason };
  }
  if (id === 'lkk') return lkk.verifyProxy(yA, yB, a.message, { warrant: GAME_WARRANT, rA: BigInt(`0x${s.rA}`), sig }, GAME_TODAY);
  const c = a.signature.cert as Record<string, string>;
  const mode: cert.CertMode = id === 'cert' ? 'bpw' : 'naive';
  return cert.verifyProxy(yA, a.message, { j: PROXY_NAME, warrant: GAME_WARRANT, pk: BigInt(`0x${s.pk}`), cert: { R: BigInt(`0x${c.R}`), s: BigInt(`0x${c.s}`) }, sig }, GAME_TODAY, directory, mode);
}

export async function createProxyGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<ProxyAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const sec = gameSecrets(bytes);
  const yA = gExp(sec.xA);
  const yB = gExp(sec.xB);
  const mode: cert.CertMode = id === 'cert' ? 'bpw' : 'naive';
  let counter = 0;
  /** Deterministic per-game nonces: H("game-nonce", seed, counter). */
  const nonce = (): bigint => {
    counter += 1;
    return 1n + (hashToScalar('game-nonce', hx(sec.nonceSeed), String(counter)) % (Q - 1n));
  };
  const K = gExp(sec.k);
  const rA = gExp(sec.kA);
  const sA = (sec.kA + sec.xA * lkk.warrantHash(GAME_WARRANT, rA)) % Q;
  const certificate = id === 'cert' || id === 'cert-naive' ? signWithNonce(sec.xA, cert.certPayload(PROXY_NAME, yB, GAME_WARRANT, mode), nonce()) : null;
  const directory: cert.Directory = new Map([['Alice', [yA]], [PROXY_NAME, [yB]]]);
  const bobMessages: string[] = [];
  const transcript: StudentQuery[] = [];
  let helpers = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const helper = (): void => {
    helpers += 1;
    if (helpers > MAX_HELPER_CALLS) fail(new RangeError(HELPER_LIMIT_MESSAGE));
  };
  const sigOut = (s: Signature): WireValue => ({ R: hx(s.R), s: hx(s.s) });
  const args = (raw: unknown, n: number): unknown[] => {
    const a = argList(raw);
    if (a.length !== n) fail(new TypeError(ARGS_MESSAGE));
    return a;
  };
  const secretOf = (v: unknown): bigint => {
    if (!isHex(v)) return fail(new TypeError(HEX_MESSAGE));
    return BigInt(`0x${v}`) % Q;
  };
  const messageOf = (v: unknown): string => (isMessage(v) ? v : fail(new TypeError(MESSAGE_MESSAGE)));

  const view = (): WireValue => ({
    scheme: ex.scheme,
    p: hx(P), q: hx(Q), g: hx(G),
    x: hx(sec.xA), y: hx(yA),
    bobKey: hx(yB),
    prefix: GAME_WARRANT.prefix, notBefore: GAME_WARRANT.notBefore, notAfter: GAME_WARRANT.notAfter, today: GAME_TODAY,
    K: id === 'muo' ? hx(K) : null,
    k: id === 'muo' ? hx(sec.k) : null,
    rA: id === 'lkk' ? hx(rA) : null,
    sA: id === 'lkk' ? hx(sA) : null,
    cert: certificate ? sigOut(certificate) : null,
    signatureFields: [...SIGNATURE_FIELDS[id]],
  });

  const parseResult = (raw: unknown): ProxyAnswer => {
    checkOpen();
    const fields = SIGNATURE_FIELDS[id];
    const obj = typeof raw === 'object' && raw !== null && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
    const sig = obj && typeof obj.signature === 'object' && obj.signature !== null && !Array.isArray(obj.signature) ? (obj.signature as Record<string, unknown>) : null;
    const good = obj !== null && Object.keys(obj).length === 2 && isMessage(obj.message) && sig !== null
      && Object.keys(sig).length === fields.length
      && fields.every((f) => f === 'cert'
        ? typeof sig.cert === 'object' && sig.cert !== null && !Array.isArray(sig.cert) && Object.keys(sig.cert).length === 2 && isHex((sig.cert as Record<string, unknown>).R) && isHex((sig.cert as Record<string, unknown>).s)
        : isHex(sig[f]));
    if (!good) return fail(new TypeError(RETURN_MESSAGE));
    return { message: obj.message as string, signature: sig as ProxyAnswer['signature'] };
  };

  return {
    oracles: Object.freeze({
      view: async (raw: unknown) => {
        checkOpen();
        args(raw, 0);
        transcript.push({ method: 'view', input: '', output: `scheme ${ex.scheme}` });
        return view();
      },
      bob_sign: async (raw: unknown) => {
        checkOpen();
        const [m] = args(raw, 1);
        const message = messageOf(m);
        if (bobMessages.length >= MAX_BOB_SIGNATURES) return fail(new RangeError(BOB_LIMIT_MESSAGE));
        bobMessages.push(message);
        // Bob's ordinary signature: 11 || M in the BPW exercise, M itself everywhere else.
        const s = signWithNonce(sec.xB, cert.standardPayload(message, mode), nonce());
        transcript.push({ method: 'bob_sign', input: message, output: 'Bob’s ordinary signature' });
        return sigOut(s);
      },
      sign: async (raw: unknown) => {
        checkOpen();
        const [secret, m] = args(raw, 2);
        helper();
        return sigOut(signWithNonce(secretOf(secret), enc(messageOf(m)), nonce()));
      },
      proxy_sign: async (raw: unknown) => {
        checkOpen();
        const [secret, m] = args(raw, 2);
        if (id !== 'cert' && id !== 'cert-naive') return fail(new TypeError(SCHEME_MESSAGE));
        helper();
        return sigOut(signWithNonce(secretOf(secret), cert.proxyPayload(yA, messageOf(m), mode), nonce()));
      },
      certify: async (raw: unknown) => {
        checkOpen();
        const [secret, name, key] = args(raw, 3);
        if (id !== 'cert' && id !== 'cert-naive') return fail(new TypeError(SCHEME_MESSAGE));
        if (typeof name !== 'string' || name.length > 40) return fail(new TypeError('A name is a string of at most 40 characters.'));
        if (!isHex(key)) return fail(new TypeError(HEX_MESSAGE));
        helper();
        return sigOut(signWithNonce(secretOf(secret), cert.certPayload(name, BigInt(`0x${key}`) % P, GAME_WARRANT, mode), nonce()));
      },
      warrant_hash: async (raw: unknown) => {
        checkOpen();
        const [r] = args(raw, 1);
        if (id !== 'lkk') return fail(new TypeError(SCHEME_MESSAGE));
        if (!isHex(r)) return fail(new TypeError(HEX_MESSAGE));
        helper();
        return hx(lkk.warrantHash(GAME_WARRANT, BigInt(`0x${r}`) % P));
      },
    }),
    parseResult,
    finish: async (answer: ProxyAnswer) => {
      const a = parseResult(answer);
      closed = true;
      const verdict = judgeAnswer(id, a, yA, yB, K, directory);
      const won = verdict.ok;
      return {
        won,
        title: won ? 'Accepted as Bob’s proxy signature' : 'Rejected',
        detail: won ? `Victor accepted “${a.message}” as a proxy signature by Bob on Alice’s behalf. Bob never signed it.` : `Victor rejected it: ${verdict.reason}.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, message: a.message, bobSigned: bobMessages.length, accepted: won },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
