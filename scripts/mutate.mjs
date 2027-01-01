#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'brief D(1): MUO proxy key σ = x + k mod q (K dropped from the exponent)',
    file: 'src/proxy/muo.ts',
    anchor: 'return { sigma: modQ(x + k * encodeElementScalar(K)), K };',
    replace: 'return { sigma: modQ(x + k + 0n * encodeElementScalar(K)), K };',
    owner: UNIT('acceptance A: g^σ equals the proxy public key y·K^K for 100 seeded delegations'),
  },
  {
    id: 'M02', what: 'brief D(2): the verifier skips the certificate check',
    file: 'src/proxy/cert.ts',
    anchor: "check('cert', certV.ok, ",
    replace: "check('cert', certV.ok || certV.checks.length > 0, ",
    owner: UNIT('fail-closed: a certificate that does not verify under the original’s key is rejected'),
  },
  {
    id: 'M03', what: 'brief D(3): the certificate omits the proxy’s public key',
    file: 'src/proxy/cert.ts',
    anchor: 'const body = concat(lp(enc(j)), lp(elementBytes(pkj)), lp(encodeWarrant(w)));',
    replace: 'const body = concat(lp(enc(j)), lp(elementBytes(pkj).subarray(0, 0)), lp(encodeWarrant(w)));',
    owner: UNIT('fail-closed: a thief with Bob’s old registered key cannot use the certificate'),
  },
  {
    id: 'M04', what: 'brief D(4): the Schnorr challenge hash omits the public key',
    file: 'src/group/schnorr.ts',
    anchor: "hashToScalar('schnorr', y, R, message);",
    replace: "hashToScalar('schnorr', y - y, R, message);",
    owner: UNIT('KAT: the derived Schnorr vector (fixed x and k)'),
  },
  {
    id: 'M05', what: 'brief D(5): in certificate mode the proxy signs with a key derived from the original’s secret',
    file: 'src/parties/scenarios.ts',
    anchor: 'alice = new OriginalSigner(NAMES.original, random), bob = ProxySigner.create(NAMES.proxy, random), mode',
    replace: 'alice = new OriginalSigner(NAMES.original, random), bob = ProxySigner.fromSecret(NAMES.proxy, alice.mintProxySecret(), random), mode',
    owner: UNIT('acceptance C (certificates): the original, with every key it holds'),
  },
  {
    id: 'M06', what: 'the verifier skips the directory: any key passes as the proxy’s',
    file: 'src/proxy/cert.ts',
    anchor: "check('proxy-registered', registered.includes(ps.pk),",
    replace: "check('proxy-registered', registered.includes(ps.pk) || ps.pk > 1n,",
    owner: UNIT('acceptance C (certificates): the original, with every key it holds'),
  },
  {
    id: 'M07', what: 'BPW tags dropped: a proxy signature covers the same bytes as a standard one',
    file: 'src/proxy/cert.ts',
    anchor: "return mode === 'bpw' ? concat(Uint8Array.of(TAG_PROXY), lp(elementBytes(pki)), lp(enc(message))) : enc(message);",
    replace: "return mode === 'bpw' && pki > 0n ? concat(Uint8Array.of(TAG_STANDARD), enc(message)) : enc(message);",
    owner: UNIT('BPW section 4, naive implementation'),
  },
  {
    id: 'M08', what: 'the message-space check accepts any message',
    file: 'src/proxy/warrant.ts',
    anchor: "check('in-space', message.startsWith(w.prefix),",
    replace: "check('in-space', message.startsWith(w.prefix) || message.length > 0,",
    owner: UNIT('fail-closed: a message outside the message space'),
  },
  {
    id: 'M09', what: 'the validity window has no end date',
    file: 'src/proxy/warrant.ts',
    anchor: 'w.notBefore <= today && today <= w.notAfter,',
    replace: 'w.notBefore <= today && today <= w.notAfter + 100000,',
    owner: UNIT('fail-closed: an expired warrant is rejected with its reason'),
  },
  {
    id: 'M10', what: 'a non-canonical s ≥ q is accepted',
    file: 'src/group/schnorr.ts',
    anchor: 'const sOk = isScalar(sig.s);',
    replace: 'const sOk = isScalar(sig.s) || sig.s > 0n;',
    owner: UNIT('fail-closed: a malformed signature scalar s ≥ q is rejected'),
  },
  {
    id: 'M11', what: 'no subgroup check: any 1 < y < p counts as a group element',
    file: 'src/group/group.ts',
    anchor: 'export const inSubgroup = (y: bigint): boolean => y > 1n && y < P && modPow(y, Q) === 1n;',
    replace: 'export const inSubgroup = (y: bigint): boolean => y > 1n && y < P && modPow(y, Q) > 0n;',
    owner: UNIT('subgroup membership: g^k is in'),
  },
  {
    id: 'M12', what: 'the WBZD forgery uses the wrong cancelling term (shown on the page)',
    file: 'src/proxy/lkk.ts',
    anchor: 'const rA = mulP(modInv(yB, P), gExp(c));',
    replace: 'const rA = mulP(modInv(mulP(yB, yB), P), gExp(c));',
    owner: CLAIM('the warrant patch: Alice’s LKK forgery in Bob’s name re-verified outside the page'),
  },
  {
    id: 'M13', what: 'the MUO proxy public key uses K^(K+1) (shown on the page)',
    file: 'src/proxy/muo.ts',
    anchor: 'export const proxyPublic = (y: bigint, K: bigint): bigint => mulP(y, modPow(K, encodeElementScalar(K)));',
    replace: 'export const proxyPublic = (y: bigint, K: bigint): bigint => mulP(y, modPow(K, encodeElementScalar(K) + 1n));',
    owner: CLAIM('partial delegation: g^σ = y·K^K and the proxy signature re-verified outside the page'),
  },
  {
    id: 'M14', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/flawPanel.ts',
    anchor: "all ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-head' }, 'What partial delegation does NOT give you'), h('p', {}, NEGATIVE_CLAIM)) : '',",
    replace: "'',",
    owner: CLAIM('the negative claim: a signature the original signer made verifies as a proxy signature'),
  },
  {
    id: 'M15', what: 'a check inside the fixture not enforced: K in the subgroup (§4.1d bite, assertion 2)',
    file: 'src/proxy/muo.ts',
    anchor: "verdictOf([check('K-in-group', kOk, 'K is an element of the order-q subgroup')",
    replace: "verdictOf([check('K-in-group', kOk, 'K is an element of the order-q subgroup', false)",
    owner: CLAIM('the negative claim: a signature the original signer made verifies as a proxy signature'),
  },
  {
    id: 'M16', what: 'the sanitizer’s collision uses the wrong sign: the new opening misses the hash (shown on the page)',
    file: 'src/sanitize/chameleon.ts',
    anchor: 'return { rho, delta: modQ(k2 - admE(m2, rho) * x) };',
    replace: 'return { rho, delta: modQ(k2 + admE(m2, rho) * x) };',
    owner: CLAIM('sanitizable: the changed block opens the same chameleon hash outside the page'),
  },
  {
    id: 'M17', what: 'the judge blames the sanitizer without a collision',
    file: 'src/sanitize/sanitizable.ts',
    anchor: 'sanitized: differ && same,',
    replace: 'sanitized: differ || same,',
    owner: UNIT('accountability: the judge sees two openings of one value'),
  },
  {
    id: 'M18', what: 'fixed blocks are not covered by the signature',
    file: 'src/sanitize/sanitizable.ts',
    anchor: 'parts.push(lp(concat(Uint8Array.of(0), u32be(i), enc(b.text))));',
    replace: 'parts.push(lp(concat(Uint8Array.of(0), u32be(i), enc(b.text).subarray(0, 0))));',
    owner: UNIT('immutability: a changed fixed block fails'),
  },
  {
    id: 'M19', what: 'Krawczyk–Rabin key extraction with the wrong sign (shown on the page)',
    file: 'src/sanitize/chameleon.ts',
    anchor: 'modQ((krM(m2) - krM(m)) * modInv(modQ(r - r2), Q));',
    replace: 'modQ((krM(m) - krM(m2)) * modInv(modQ(r - r2), Q));',
    owner: CLAIM('sanitizable: the changed block opens the same chameleon hash outside the page'),
  },
  {
    id: 'M20', what: 'the MUO proxy checks congruence (1) against y alone',
    file: 'src/proxy/muo.ts',
    anchor: "check('congruence', sOk && kOk && modPow(G, p.sigma) === proxyPublic(y, p.K),",
    replace: "check('congruence', sOk && kOk && modPow(G, p.sigma) !== y,",
    owner: UNIT('the proxy refuses a bad delivery'),
  },
  {
    id: 'M22', what: 'review P1: the then-and-now check runs as of Victor’s date, so the signing-day verdict is lost',
    file: 'src/parties/scenarios.ts',
    anchor: 'atSigning: ps ? cert.verifyProxy(s.alice.y, message, ps, TODAY, s.directory, mode) : null,',
    replace: 'atSigning: ps ? cert.verifyProxy(s.alice.y, message, ps, today, s.directory, mode) : null,',
    owner: CLAIM('review P1: registered, authorised, expired and revoked'),
  },
  {
    id: 'M23', what: 'review P1: the lifecycle terms (revocation out of scope) dropped',
    file: 'src/ui/certPanel.ts',
    anchor: "h('div', { class: 'callout callout-info', id: 'ce-lifecycle' },",
    replace: "h('div', { class: 'callout callout-info', id: 'ce-lifecycle-gone' },",
    owner: CLAIM('review P1: registered, authorised, expired and revoked'),
  },
  {
    id: 'M24', what: 'review P2: the lab-adaptations note (RFC 8247 warning) dropped from the group',
    file: 'src/ui/schnorrPanel.ts',
    anchor: "{ id: 'sc-adaptations' })",
    replace: "{ id: 'sc-adaptations-gone' })",
    owner: CLAIM('review P2: the group and the key-prefixed Schnorr encoding'),
  },
  {
    id: 'M25', what: 'review P3: the accountability row dropped from the comparison',
    file: 'src/ui/sanitizePanel.ts',
    anchor: "h('tr', { 'data-row': 'accountability' },",
    replace: "h('tr', { 'data-row': 'accountability-gone' },",
    owner: CLAIM('review P3: signing new messages and editing'),
  },
  {
    id: 'M26', what: "revocation: a record counts without its signature verifying under Alice’s key",
    file: 'src/proxy/revocation.ts',
    anchor: "x.verdict.ok && x.thisCert && x.record.revokedOn <= day",
    replace: "x.thisCert && x.record.revokedOn <= day",
    owner: UNIT('fail-closed: a forged revocation — signed by Mallory, or by Bob — is refused and revokes nothing'),
  },
  {
    id: 'M27', what: "revocation: the record’s date is not signed",
    file: 'src/proxy/revocation.ts',
    anchor: "lp(fromHex(id)), u32be(revokedOn));",
    replace: "lp(fromHex(id)), u32be(revokedOn * 0));",
    owner: UNIT('fail-closed: Alice’s record with its date moved earlier after she signed is refused'),
  },
  {
    id: 'M28', what: "revocation: a record revokes whatever certificate it names",
    file: 'src/proxy/revocation.ts',
    anchor: "x.verdict.ok && x.thisCert && x.record.revokedOn <= day",
    replace: "x.verdict.ok && x.record.revokedOn <= day",
    owner: UNIT('fail-closed: a record naming another certificate does not revoke this one'),
  },
  {
    id: 'M29', what: "revocation: the revocation day itself still authorises (boundary off by one)",
    file: 'src/proxy/revocation.ts',
    anchor: "x.verdict.ok && x.thisCert && x.record.revokedOn <= day",
    replace: "x.verdict.ok && x.thisCert && x.record.revokedOn < day",
    owner: UNIT('a revocation Alice signed withdraws the certificate from its date on, inclusive'),
  },
  {
    id: 'M30', what: "revocation: question 1 is asked about Victor’s date, not the signing date",
    file: 'src/proxy/revocation.ts',
    anchor: "const base = verifyAsOf(pki, message, ps, signedAt, directory, seen);",
    replace: "const base = verifyAsOf(pki, message, ps, today, directory, seen);",
    owner: CLAIM('revocation: each case re-derived outside the page'),
  },
  {
    id: 'M31', what: "time-stamp: question 1 uses the proxy’s claimed date even when a time-stamp is required",
    file: 'src/proxy/revocation.ts',
    anchor: "if (tsa.token) signedAt = tsa.token.time;",
    replace: "if (tsa.token) signedAt = ps.claimedOn;",
    owner: CLAIM('the negative claim (revocation)'),
  },
  {
    id: 'M32', what: "time-stamp: the token is not checked under the authority’s key",
    file: 'src/proxy/revocation.ts',
    anchor: "check('time-stamp', stamp.ok, ",
    replace: "check('time-stamp', stamp.ok || stamp.checks.length > 0, ",
    owner: UNIT('a trusted time-stamp stops the backdating'),
  },
  {
    id: 'M33', what: "revocation: the proxy’s claimed date is not signed",
    file: 'src/proxy/revocation.ts',
    anchor: "lp(enc(message)), u32be(claimedOn));",
    replace: "lp(enc(message)), u32be(claimedOn * 0));",
    owner: UNIT('fail-closed: the claimed date is signed'),
  },
  {
    id: 'M34', what: "revocation: the backdating limitation dropped from the page",
    file: 'src/ui/certPanel.ts',
    anchor: "{ class: 'negative-claim', id: 'rv-limit',",
    replace: "{ class: 'negative-claim', id: 'rv-limit-gone',",
    owner: CLAIM('the negative claim (revocation)'),
  },
  {
    id: 'M35', what: "revocation: the case control loses its own name (two controls called “What happens”)",
    file: 'src/ui/certPanel.ts',
    anchor: "control('rv-case', 'Revocation case',",
    replace: "control('rv-case', 'What happens',",
    owner: CLAIM('revocation: the control and both questions are labelled'),
  },
  {
    id: 'M21', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
