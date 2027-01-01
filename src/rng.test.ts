import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { cryptoBytes, DEFAULT_BYTES } from './rng';

describe('Randomness (batch requirement 3)', () => {
  it('the shipped default source is crypto.getRandomValues', () => {
    expect(DEFAULT_BYTES).toBe(cryptoBytes);
    const spy = vi.spyOn(crypto, 'getRandomValues');
    const a = DEFAULT_BYTES(64);
    const b = DEFAULT_BYTES(70000);
    expect(a).toHaveLength(64);
    expect(b).toHaveLength(70000);
    expect(spy).toHaveBeenCalledTimes(3);
    spy.mockRestore();
  });
  it('no UI or party module imports the seeded test generator or Math.random', () => {
    for (const dir of ['ui', 'parties', 'proxy', 'group', 'sanitize']) {
      for (const f of readdirSync(join(__dirname, dir)).filter((n) => !n.endsWith('.test.ts'))) {
        expect(readFileSync(join(__dirname, dir, f), 'utf8'), `${dir}/${f}`).not.toMatch(/testing\/seeded|Math\.random/);
      }
    }
    expect(readFileSync(join(__dirname, 'main.ts'), 'utf8')).not.toMatch(/testing\/seeded|Math\.random/);
  });
});
