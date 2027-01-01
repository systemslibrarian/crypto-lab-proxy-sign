/**
 * Shared browser/Python fixtures: games the page ran from fixed bytes, the view each program saw,
 * its answer and whether Victor accepted it. The Python kit rebuilds each game from the same bytes
 * with its own code, must show the same view, must reach the same answers with its own copy of the
 * programs, and must give the same verdicts.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, GAME_BYTES, createProxyGame, type ExerciseId } from './proxy-game';
import { control, worked } from './strategies';
import { hexOf } from '../group/bytes';

const FILE = resolve('python/fixtures/cases.json');

async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createProxyGame(id, { randomBytes: () => bytes });
  const views: unknown[] = [];
  const o = game.oracles as Record<string, (a: unknown) => Promise<unknown>>;
  const oracle = {
    view: async () => { const v = await o.view([]); views.push(v); return v; },
    sign: (a: unknown) => o.sign(a), bob_sign: (a: unknown) => o.bob_sign(a), warrant_hash: (a: unknown) => o.warrant_hash(a), proxy_sign: (a: unknown) => o.proxy_sign(a),
  };
  const answer = await strategy(oracle);
  return { view: views[0], answer, won: (await game.finish(answer as never)).won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: games from fixed bytes, the view, each program’s answer and Victor’s verdict', async () => {
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2]) {
          const bytes = Uint8Array.from({ length: GAME_BYTES }, (_, i) => (s * 101 + i * 29 + id.length * 7) & 255);
          const w = await record(id, worked, bytes);
          const c = await record(id, control, bytes);
          cases.push({ exercise: id, bytes: hexOf(bytes), view: w.view, worked: { answer: w.answer, won: w.won }, control: { answer: c.answer, won: c.won } });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { cases: { exercise: ExerciseId; bytes: string; view: unknown; worked: { answer: unknown; won: boolean }; control: { answer: unknown; won: boolean } }[] };
    expect(data.cases).toHaveLength(8);
    for (const c of data.cases) {
      const bytes = Uint8Array.from(c.bytes.match(/../g)!, (h) => parseInt(h, 16));
      const again = await record(c.exercise, worked, bytes);
      expect(again.view, c.exercise).toEqual(c.view);
      expect(again.answer).toEqual(c.worked.answer);
      expect(again.won).toBe(c.worked.won);
      expect((await record(c.exercise, control, bytes)).won).toBe(false);
    }
    expect(data.cases.map((c) => c.worked.won)).toEqual([true, true, true, true, true, true, false, false]);
  });
});
