import { describe, expect, it } from 'vitest';
import { ARGS_MESSAGE, BOB_LIMIT_MESSAGE, CLOSED_MESSAGE, EXERCISES, GAME_BYTES, HELPER_LIMIT_MESSAGE, HEX_MESSAGE, MAX_BOB_SIGNATURES, MAX_HELPER_CALLS, MESSAGE_MESSAGE, RETURN_MESSAGE, SCHEME_MESSAGE, createProxyGame, gameSecrets, type ExerciseId } from './proxy-game';
import { control, worked } from './strategies';
import { gExp } from '../group/group';
import { seededBytes } from '../testing/seeded';

const fixed = (seed: number) => ({ randomBytes: (n: number) => seededBytes(seed)(n) });
async function play(id: ExerciseId, strategy: typeof worked, seed: number): Promise<boolean> {
  const game = await createProxyGame(id, fixed(seed));
  return (await game.finish((await strategy(game.oracles as never)) as never)).won;
}

describe('The proxy-signature Challenge', () => {
  it('the worked program wins exactly as predicted: muo 1, lkk 1, cert-naive 1, cert 0', async () => {
    const expected: Record<ExerciseId, boolean> = { muo: true, lkk: true, 'cert-naive': true, cert: false };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const seed of [1, 2]) expect(await play(id, worked, seed), `${id} seed ${seed}`).toBe(expected[id]);
  });

  it('the control — sign with Alice’s own key — never wins', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) expect(await play(id, control, 3), id).toBe(false);
  });

  it('the view: Alice’s own secret and what she sent Bob, never Bob’s secret', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
      const bytes = seededBytes(4)(GAME_BYTES);
      const sec = gameSecrets(bytes);
      const game = await createProxyGame(id, { randomBytes: () => bytes });
      const v = (await game.oracles.view([])) as Record<string, unknown>;
      expect(v.x).toBe(sec.xA.toString(16));
      expect(v.bobKey).toBe(gExp(sec.xB).toString(16));
      expect(JSON.stringify(v)).not.toContain(sec.xB.toString(16));
      expect(v.K !== null).toBe(id === 'muo');
      expect(v.rA !== null).toBe(id === 'lkk');
      expect(v.cert !== null).toBe(id.startsWith('cert'));
      expect(v.signatureFields).toBeInstanceOf(Array);
    }
  });

  it('attribution: an MUO signature under a K Alice did not issue to Bob is not a win', async () => {
    const game = await createProxyGame('muo', fixed(5));
    const v = (await game.oracles.view(undefined)) as Record<string, string>;
    const q = BigInt(`0x${v.q}`), x = BigInt(`0x${v.x}`);
    // A fresh delegation Alice makes for "somebody": k = 7.
    const K2 = gExp(7n);
    const sigma = (x + 7n * (K2 % q)) % q;
    const s = (await game.oracles.sign([sigma.toString(16), 'Purchase order: x'])) as Record<string, string>;
    const r = await game.finish({ message: 'Purchase order: x', signature: { K: K2.toString(16), R: s.R, s: s.s } });
    expect(r.won).toBe(false);
    expect(r.detail).toMatch(/not the K Alice issued to Bob/);
  });

  it('fails closed: bad arguments, non-hex secrets, long messages, wrong-scheme helpers, Bob’s limit, helper limit, malformed answers, sticky failure', async () => {
    for (const bad of [[], ['a'], ['zz', 'm'], ['a', 5], ['a', 'x'.repeat(201)]]) {
      const g = await createProxyGame('muo', fixed(1));
      await expect(g.oracles.sign(bad)).rejects.toThrow(bad.length !== 2 ? ARGS_MESSAGE : typeof bad[1] === 'string' && bad[1].length <= 200 ? HEX_MESSAGE : MESSAGE_MESSAGE);
      await expect(g.oracles.view([])).rejects.toThrow();
    }
    const v1 = await createProxyGame('muo', fixed(1));
    await expect(v1.oracles.view(['x'])).rejects.toThrow(ARGS_MESSAGE);
    for (const [id, method, a] of [['muo', 'proxy_sign', ['a', 'm']], ['lkk', 'certify', ['a', 'Bob', 'b']], ['cert', 'warrant_hash', 'ab']] as const) {
      const g = await createProxyGame(id, fixed(1));
      await expect((g.oracles as Record<string, (x: unknown) => Promise<unknown>>)[method](a)).rejects.toThrow(SCHEME_MESSAGE);
    }
    const bob = await createProxyGame('cert', fixed(1));
    for (let i = 0; i < MAX_BOB_SIGNATURES; i++) await bob.oracles.bob_sign(`Purchase order: ${i}`);
    await expect(bob.oracles.bob_sign('Purchase order: one more')).rejects.toThrow(BOB_LIMIT_MESSAGE);
    const helpers = await createProxyGame('lkk', fixed(1));
    for (let i = 0; i < MAX_HELPER_CALLS; i++) await helpers.oracles.warrant_hash('ab');
    await expect(helpers.oracles.warrant_hash('ab')).rejects.toThrow(HELPER_LIMIT_MESSAGE);
    for (const bad of [null, 5, {}, { message: 'm' }, { message: 'm', signature: { K: 'a', R: 'b' } }, { message: 'm', signature: { K: 'a', R: 'b', s: 'XY' } }, { message: 'm', signature: { K: 'a', R: 'b', s: 'c' }, extra: 1 }, { message: 7, signature: { K: 'a', R: 'b', s: 'c' } }]) {
      const g = await createProxyGame('muo', fixed(1));
      await expect(g.finish(bad as never)).rejects.toThrow(RETURN_MESSAGE);
    }
    const certBad = await createProxyGame('cert', fixed(1));
    await expect(certBad.finish({ message: 'm', signature: { pk: 'a', cert: { R: 'b' }, R: 'c', s: 'd' } } as never)).rejects.toThrow(RETURN_MESSAGE);
    const sticky = await createProxyGame('muo', fixed(1));
    await expect(sticky.oracles.sign(['zz', 'm'])).rejects.toThrow(HEX_MESSAGE);
    await expect(sticky.oracles.view([])).rejects.toThrow(HEX_MESSAGE);
    const done = await createProxyGame('muo', fixed(1));
    await done.finish({ message: 'm', signature: { K: 'a', R: 'b', s: 'c' } });
    await expect(done.oracles.view([])).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('draws exactly 320 random bytes per game, five 64-byte blocks, and refuses a bad random source', async () => {
    let calls = 0;
    await createProxyGame('muo', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return new Uint8Array(n).fill(1); } });
    expect(calls).toBe(1);
    expect(GAME_BYTES).toBe(320);
    await expect(createProxyGame('muo', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
  });
});
