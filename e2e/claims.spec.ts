import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file re-implements the group arithmetic, the
 * hash-to-scalar and Schnorr verification with BigInt and node:crypto, from the encodings the lab
 * documents, and checks each verdict the page printed against it.
 */
const rfc = JSON.parse(readFileSync('src/group/rfc5114-vectors.json', 'utf8')) as Record<string, string>;
const P = BigInt(`0x${rfc.p}`), Q = BigInt(`0x${rfc.q}`), G = BigInt(`0x${rfc.g}`);
const big = (h: string): bigint => BigInt(`0x${h}`);
function pow(b: bigint, e: bigint, m = P): bigint {
  let r = 1n; b %= m;
  for (; e > 0n; e >>= 1n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; }
  return r;
}
const bytesOf = (x: bigint, n: number): Buffer => Buffer.from(x.toString(16).padStart(n * 2, '0'), 'hex');
const lp = (b: Buffer): Buffer => { const l = Buffer.alloc(4); l.writeUInt32BE(b.length); return Buffer.concat([l, b]); };
const u32 = (n: number): Buffer => { const l = Buffer.alloc(4); l.writeUInt32BE(n); return l; };
type F = string | bigint | Buffer;
const fb = (f: F): Buffer => (typeof f === 'string' ? Buffer.from(f, 'utf8') : typeof f === 'bigint' ? bytesOf(f, 256) : f);
function H(tag: string, ...fields: F[]): bigint {
  const input = Buffer.concat([lp(Buffer.from('crypto-lab-proxy-sign/v1')), lp(Buffer.from(tag)), ...fields.map((f) => lp(fb(f)))]);
  const d = Buffer.concat([createHash('sha256').update(Buffer.concat([Buffer.from([0]), input])).digest(), createHash('sha256').update(Buffer.concat([Buffer.from([1]), input])).digest()]);
  return BigInt(`0x${d.toString('hex')}`) % Q;
}
const inGroup = (y: bigint): boolean => y > 1n && y < P && pow(y, Q) === 1n;
const schnorrOk = (y: bigint, msg: Buffer, R: bigint, s: bigint): boolean =>
  inGroup(y) && inGroup(R) && s >= 0n && s < Q && pow(G, s) === (R * pow(y, H('schnorr', y, R, msg))) % P;
const warrant = (w: { prefix: string; notBefore: number; notAfter: number }): Buffer => Buffer.concat([lp(Buffer.from(w.prefix)), u32(w.notBefore), u32(w.notAfter)]);

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

test.describe('displayed claims', () => {
  test('plain Schnorr: the signature re-verified outside the page; a tampered message refused; stale verdict retired, no-op kept', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Plain Schnorr/);
    await expect(page.locator('#sc-out .verdict[data-verdict="valid"]')).toBeVisible();
    type D = { y: string; message: string; checked: string; R: string; s: string; ok: boolean };
    const d = await raw<D>(page, 'sc-raw');
    expect(schnorrOk(big(d.y), Buffer.from(d.message), big(d.R), big(d.s))).toBe(true);
    expect(d.ok).toBe(true);
    // No-op guard: typing the same value again does not retire the verdict.
    await page.locator('#sc-checked').fill(d.checked);
    await expect(page.locator('#sc-out .verdict[data-verdict="valid"]')).toBeVisible();
    await page.locator('#sc-checked').fill(`${d.checked}!`);
    await expect(page.locator('#sc-out .evidence-retired')).toContainText('no longer applies');
    await expect(page.locator('#sc-out .verdict')).toHaveCount(0);
    await page.locator('#sc-run').click();
    await expect(page.locator('#sc-out .verdict[data-verdict="rejected"]')).toContainText('REJECTED');
    const t = await raw<D>(page, 'sc-raw');
    expect(schnorrOk(big(t.y), Buffer.from(t.checked), big(t.R), big(t.s))).toBe(false);
    expect(schnorrOk(big(t.y), Buffer.from(t.message), big(t.R), big(t.s))).toBe(true);
    await expect(page.locator('#sc-checks [data-check="equation"]')).toHaveAttribute('data-ok', 'false');
  });

  test('partial delegation: g^σ = y·K^K and the proxy signature re-verified outside the page under y′, not under y', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Partial delegation/);
    await expect(page.locator('#mu-out .verdict[data-verdict="valid"]')).toBeVisible();
    type D = { y: string; sigma: string; K: string; yPrime: string; message: string; R: string; s: string; valid: boolean; validUnderY: boolean };
    const d = await raw<D>(page, 'mu-raw');
    const y = big(d.y), K = big(d.K);
    const yPrime = (y * pow(K, K % Q)) % P;
    expect(d.yPrime).toBe(yPrime.toString(16));
    expect(pow(G, big(d.sigma))).toBe(yPrime);
    expect(schnorrOk(yPrime, Buffer.from(d.message), big(d.R), big(d.s))).toBe(true);
    expect(schnorrOk(y, Buffer.from(d.message), big(d.R), big(d.s))).toBe(false);
    expect([d.valid, d.validUnderY]).toEqual([true, false]);
    await expect(page.locator('#mu-eq')).toHaveAttribute('data-equal', 'true');
    await expect(page.locator('#mu-out .verdict[data-verdict="rejected-under-y"]')).toBeVisible();
  });

  test('the negative claim: a signature the original signer made verifies as a proxy signature — VALID — AND UNATTRIBUTABLE', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The flaw/);
    const fixture = page.locator('#fl-fixture');
    // 1. Reached through the UI: Alice signs the order typed here.
    await page.locator('#fl-message').fill('Purchase order: 12 espresso machines');
    await page.locator('#fl-run').click();
    await expect(fixture.locator('.verdict[data-verdict="valid-and-unattributable"]')).toBeVisible();
    await expect(fixture.locator('[data-field="fl-alice-message"]')).toHaveText('Purchase order: 12 espresso machines');
    // 2. Every check the page renders in the fixture is enforced and green.
    const keys = await fixture.locator('[data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(keys.length).toBe(8);
    for (const k of keys) expect(k.endsWith(':true'), k).toBe(true);
    await expect(fixture.locator('[data-enforced="false"]')).toHaveCount(0);
    await expect(fixture.locator('.verdict-fail')).toHaveCount(0);
    // Re-derived outside the page: both signatures verify under the same y′.
    type S = { message: string; R: string; s: string; K: string; valid: boolean };
    const d = await raw<{ y: string; K: string; bob: S; alice: S }>(page, 'fl-raw');
    const yPrime = (big(d.y) * pow(big(d.K), big(d.K) % Q)) % P;
    for (const s of [d.bob, d.alice]) {
      expect(s.K).toBe(d.K);
      expect(schnorrOk(yPrime, Buffer.from(s.message), big(s.R), big(s.s))).toBe(true);
    }
    expect(d.alice.message).toBe('Purchase order: 12 espresso machines');
    // 3. The limitation is on screen in this state.
    const claim = fixture.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('Every signature here verifies. In partial delegation that is the problem: a valid proxy signature cannot tell you whether the proxy or the original signer made it.');
    // Beside it, the same attempt under certificates is rejected.
    await expect(page.locator('#fl-cert .verdict[data-verdict="cert-rejected"]')).toBeVisible();
  });

  test('the warrant patch: Alice’s LKK forgery in Bob’s name re-verified outside the page under yB · rA · yA^h', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The flaw/);
    await expect(page.locator('#fl-lkk .verdict[data-verdict="valid-and-framed"]')).toBeVisible();
    type L = { yA: string; yB: string; warrant: { prefix: string; notBefore: number; notAfter: number }; aliceRA: string; aliceR: string; aliceS: string; bobRA: string; valid: boolean };
    const { lkk, alice } = await raw<{ lkk: L; alice: { message: string } }>(page, 'fl-raw');
    const rA = big(lkk.aliceRA);
    const yP = (((big(lkk.yB) * rA) % P) * pow(big(lkk.yA), H('lkk-warrant', warrant(lkk.warrant), rA))) % P;
    expect(schnorrOk(yP, Buffer.from(alice.message), big(lkk.aliceR), big(lkk.aliceS))).toBe(true);
    expect(alice.message.startsWith(lkk.warrant.prefix)).toBe(true);
    expect(lkk.aliceRA).not.toBe(lkk.bobRA);
    const keys = await page.locator('#fl-lkk-alice [data-check]').evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.ok));
    expect(keys.every((k) => k === 'true')).toBe(true);
  });

  test('delegation by certificate: honest signature re-verified outside the page; each edge case rejected naming its cause; Alice rejected; naive scheme accepts a repackaged standard signature', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /By certificate/);
    await expect(page.locator('#ce-out .verdict[data-verdict="valid"]')).toBeVisible();
    type D = { aliceY: string; bobPk: string; message: string; valid: boolean; reason: string; proxySignature: { j: string; warrant: { prefix: string; notBefore: number; notAfter: number }; pk: string; certR: string; certS: string; R: string; s: string }; aliceAttempts: { ok: boolean }[]; standardAsProxy: boolean };
    const d = await raw<D>(page, 'ce-raw');
    const ps = d.proxySignature;
    const certBody = Buffer.concat([Buffer.from([0]), lp(Buffer.from(ps.j)), lp(bytesOf(big(ps.pk), 256)), lp(warrant(ps.warrant))]);
    const proxyBody = Buffer.concat([Buffer.from([1]), lp(bytesOf(big(d.aliceY), 256)), lp(Buffer.from(d.message))]);
    expect(schnorrOk(big(d.aliceY), certBody, big(ps.certR), big(ps.certS))).toBe(true);
    expect(schnorrOk(big(ps.pk), proxyBody, big(ps.R), big(ps.s))).toBe(true);
    expect(ps.pk).toBe(d.bobPk);
    expect(d.aliceAttempts.every((a) => !a.ok)).toBe(true);
    expect(d.standardAsProxy).toBe(false);
    const causes: Record<string, RegExp> = { expired: /valid on 2027-02-04/, outside: /message space/, malformed: /canonical/, 'old-key': /certificate verifies/ };
    for (const [c, cause] of Object.entries(causes)) {
      await page.locator('#ce-case').selectOption(c);
      await expect(page.locator('#ce-out .verdict[data-verdict="rejected"]')).toContainText(cause);
      const e = await raw<D>(page, 'ce-raw');
      expect(e.valid, c).toBe(false);
      if (c === 'malformed') expect(big(e.proxySignature.s) >= Q).toBe(true);
      if (c === 'old-key') expect(e.proxySignature.pk).not.toBe(e.bobPk);
    }
    await page.locator('#ce-case').selectOption('honest');
    await page.locator('#ce-mode').selectOption('naive');
    await expect(page.locator('#ce-out .verdict[data-verdict="standard-accepted"]')).toBeVisible();
    await expect(page.locator('#ce-out .broken-badge')).toBeVisible();
  });

  test('properties: every measured cell matches what the papers say about each scheme', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Properties/);
    // Typed from the sources: MUO is proxy-unprotected with no warrant; WBZD 3.1 breaks LKK's protection;
    // BPW section 4's first attack breaks the naive certificate scheme; Construction 4.1 holds every row.
    const expected: Record<string, [boolean, boolean, boolean, boolean]> = {
      verifies: [true, true, true, true],
      'original-cannot': [false, false, true, true],
      'names-proxy': [false, true, true, true],
      'standard-not-proxy': [true, true, false, true],
      space: [false, true, true, true],
    };
    for (const [row, cells] of Object.entries(expected)) {
      for (const [i, s] of ['muo', 'lkk', 'naive', 'bpw'].entries()) {
        await expect(page.locator(`#pr-table td[data-cell="${row}:${s}"]`), `${row} ${s}`).toHaveAttribute('data-held', String(cells[i]));
      }
    }
  });

  test('sanitizable: the changed block opens the same chameleon hash outside the page, the doctor’s s is unchanged, a fixed block is immutable, and the KR trapdoor re-derived', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Sanitizable/);
    await expect(page.locator('#sa-out .verdict[data-verdict="changed-valid"]')).toBeVisible();
    type O = { rho: string; delta: string } | null;
    type D = { pkSanit: string; id: string; original: { text: string }[]; changed: { text: string }[]; target: number; s: string; changedS: string; openings: O[]; changedOpenings: O[]; judgedSanitized: boolean; krRecovered: string };
    const d = await raw<D>(page, 'sa-raw');
    const y = big(d.pkSanit);
    const ch = (text: string, o: NonNullable<O>): bigint => {
      const m = Buffer.concat([lp(Buffer.from(d.id)), u32(d.target), Buffer.from(text)]);
      const rho = big(o.rho), e = H('adm-ch', m, bytesOf(rho, 32));
      return (((rho - ((pow(y, e) * pow(G, big(o.delta))) % P) % Q) % Q) + Q) % Q;
    };
    expect(d.original[d.target].text).not.toBe(d.changed[d.target].text);
    expect(ch(d.changed[d.target].text, d.changedOpenings[d.target]!)).toBe(ch(d.original[d.target].text, d.openings[d.target]!));
    expect(d.changedS).toBe(d.s);
    expect(d.judgedSanitized).toBe(true);
    expect(pow(G, big(d.krRecovered))).toBe(y);
    await expect(page.locator('#sa-out .verdict[data-verdict="judge-sanitizer"]')).toBeVisible();
    await page.locator('#sa-target').selectOption('2');
    await expect(page.locator('#sa-out .evidence-retired')).toBeVisible();
    await page.locator('#sa-run').click();
    await expect(page.locator('#sa-out .verdict[data-verdict="changed-rejected"]')).toContainText('REJECTED');
  });

  // ── Review 2027-01-01 ──────────────────────────────────────────────────────
  test('review P1: registered, authorised, expired and revoked are told apart; the expired signature, re-verified here, passes as of its signing day and fails as of Victor’s', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /By certificate/);
    const life = page.locator('#ce-lifecycle');
    await expect(life).toBeVisible();
    for (const t of ['Registered key', 'Currently authorised key', 'Expiration', 'Revocation — out of scope', 'What a valid signature shows']) await expect(life.locator('dt', { hasText: t })).toHaveCount(1);
    await expect(life).toContainText('None is built here: this verifier accepts a certificate until its window ends.');
    await expect(life).toContainText('Not that the key was never stolen or shared');
    await expect(page.locator('#ce-out .verdict[data-verdict="valid"]')).toContainText('made with the key Alice certified for Bob');
    await expect(page.locator('#ce-historical')).toHaveCount(0);
    await page.locator('#ce-case').selectOption('expired');
    type D = { aliceY: string; message: string; today: number; signedOn: number; atSigning: { ok: boolean } | null; valid: boolean; proxySignature: { j: string; warrant: { prefix: string; notBefore: number; notAfter: number }; pk: string; certR: string; certS: string; R: string; s: string } };
    await expect.poll(async () => (await raw<D>(page, 'ce-raw')).today).toBe(20270204);
    const d = await raw<D>(page, 'ce-raw');
    const ps = d.proxySignature;
    // Both signatures re-verified with this file's Schnorr; the window checked here on both dates.
    const certBody = Buffer.concat([Buffer.from([0]), lp(Buffer.from(ps.j)), lp(bytesOf(big(ps.pk), 256)), lp(warrant(ps.warrant))]);
    const proxyBody = Buffer.concat([Buffer.from([1]), lp(bytesOf(big(d.aliceY), 256)), lp(Buffer.from(d.message))]);
    expect(schnorrOk(big(d.aliceY), certBody, big(ps.certR), big(ps.certS))).toBe(true);
    expect(schnorrOk(big(ps.pk), proxyBody, big(ps.R), big(ps.s))).toBe(true);
    const inWindow = (day: number): boolean => ps.warrant.notBefore <= day && day <= ps.warrant.notAfter;
    expect(d.signedOn).toBe(20270115);
    expect(inWindow(d.signedOn)).toBe(true);
    expect(inWindow(d.today)).toBe(false);
    expect(d.atSigning!.ok).toBe(true);
    expect(d.valid).toBe(false);
    const hist = page.locator('#ce-historical');
    await expect(hist).toHaveAttribute('data-at-signing', 'valid');
    await expect(hist).toHaveAttribute('data-now', 'rejected');
    await expect(hist).toContainText('are separate policy questions');
    await expect(hist).toContainText('only with a trusted timestamp');
  });

  test('review P2: the group and the key-prefixed Schnorr encoding are labelled lab adaptations, with the RFC 8247 warning beside the group and in the production note', async ({ page }) => {
    await boot(page, 'dark');
    await expect(page.locator('#in-production')).toContainText('Not production software');
    await expect(page.locator('#in-production')).toContainText('RFC 8247 says SHOULD NOT be used (IKEv2 group 24)');
    await openTab(page, /Plain Schnorr/);
    const a = page.locator('#sc-adaptations');
    await expect(a).toBeVisible();
    await expect(a).toContainText('Lab adaptations, not the source papers verbatim.');
    await expect(a).toContainText('RFC 8247 section 2.4 says group 24 SHOULD NOT be used');
    await expect(a).toContainText('key-prefixed Schnorr');
    await expect(a).toContainText('BPW’s Schnorr hashes only the message and R');
  });

  test('review P3: signing new messages and editing a signed document are compared, with accountability as its own row; the mutable-block policy stays visible', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Sanitizable/);
    const t = page.locator('#sa-compare');
    await expect(t).toBeVisible();
    await expect(t.locator('tr[data-row="delegated"]')).toContainText('Signing new messages, inside a message space ω');
    await expect(t.locator('tr[data-row="delegated"]')).toContainText('Specified edits to blocks of one document already signed');
    await expect(t.locator('tr[data-row="fixed"]')).toContainText('verified exactly as signed');
    await expect(t.locator('tr[data-row="accountability"] th')).toHaveText('Accountability');
    await expect(t.locator('tr[data-row="accountability"]')).toContainText('a judge shown both openings decides');
    await expect(page.locator('#sa-original li').first()).toContainText(/\((mutable|fixed) —/);
  });
});
