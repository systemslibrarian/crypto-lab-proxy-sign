/**
 * Student Challenge: every mutation below breaks the CHALLENGER or the
 * CHECKER (never the display), and each must be caught by a named owning
 * assertion in an executed test. Syntax, import and unrelated runtime failures
 * do not count. Adapted from crypto-lab-nonce-collision's runner of the same
 * name; the restored source must pass the same tests it passed before.
 *
 * Writes test-results/student-challenge-mutations.json as evidence.
 */
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'proxy-sign-challenge-mutations-'));
const CHALLENGE = "src/challenge/proxy-game.ts";
const TESTS = ["src/challenge/proxy-game.test.ts", "src/challenge/fixtures.test.ts"];
const digest = (text) => createHash('sha256').update(text).digest('hex');
// The game ships in the lazily loaded Challenge chunk, so the production build is
// fingerprinted over every script asset, not the index entry alone.
const productionBundle = () => {
  const files = readdirSync(join(temporary, 'dist/assets')).filter((name) => name.endsWith('.js')).sort();
  if (!files.some((name) => /^student-challenge-[^.]+\.js$/.test(name))) throw new Error(`Expected a student-challenge-<hash>.js chunk, found ${files.join(', ') || 'none'}.`);
  const h = createHash('sha256');
  for (const file of files) h.update(file).update(readFileSync(join(temporary, 'dist/assets', file)));
  return { file: files.join(' '), sha256: h.digest('hex') };
};
const originals = Object.fromEntries([CHALLENGE].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

/** Each mutation names the test title that must fail with an assertion. */
const owners = {
  "inverted scorer": "the worked program wins exactly as predicted: muo 1, lkk 1, cert-naive 1, cert 0",
  "attribution ignored: any K counts as Bob's": "attribution: an MUO signature under a K Alice did not issue to Bob is not a win",
  "LKK verified under Alice's key instead of Bob's": "the worked program wins exactly as predicted: muo 1, lkk 1, cert-naive 1, cert 0",
  "Bob's ordinary signature covers the proxy payload": "the worked program wins exactly as predicted: muo 1, lkk 1, cert-naive 1, cert 0",
  "warrant hash of the wrong commitment": "the worked program wins exactly as predicted: muo 1, lkk 1, cert-naive 1, cert 0",
  "Bob's secret shown in the view": "the view: Alice’s own secret and what she sent Bob, never Bob’s secret",
  "Bob signs without limit": "fails closed: bad arguments, non-hex secrets, long messages, wrong-scheme helpers, Bob’s limit, helper limit, malformed answers, sticky failure",
  "helper calls without limit": "fails closed: bad arguments, non-hex secrets, long messages, wrong-scheme helpers, Bob’s limit, helper limit, malformed answers, sticky failure",
  "forgotten sticky failure": "fails closed: bad arguments, non-hex secrets, long messages, wrong-scheme helpers, Bob’s limit, helper limit, malformed answers, sticky failure",
  "any answer accepted": "fails closed: bad arguments, non-hex secrets, long messages, wrong-scheme helpers, Bob’s limit, helper limit, malformed answers, sticky failure",
  "non-hex secrets accepted": "fails closed: bad arguments, non-hex secrets, long messages, wrong-scheme helpers, Bob’s limit, helper limit, malformed answers, sticky failure",
  "wrong-scheme helper allowed": "fails closed: bad arguments, non-hex secrets, long messages, wrong-scheme helpers, Bob’s limit, helper limit, malformed answers, sticky failure",
  "secrets not from crypto randomness": "draws exactly 320 random bytes per game, five 64-byte blocks, and refuses a bad random source",
};

/** [name, [[file, before, after], ...]] — each anchor must occur exactly once. */
const mutations = [
  ["inverted scorer", [[CHALLENGE, "const won = verdict.ok;", "const won = !verdict.ok;"]]],
  ["attribution ignored: any K counts as Bob's", [[CHALLENGE, "return { ...v, ok: v.ok && K === issuedK,", "return { ...v, ok: v.ok,"]]],
  ["LKK verified under Alice's key instead of Bob's", [[CHALLENGE, "if (id === 'lkk') return lkk.verifyProxy(yA, yB, a.message,", "if (id === 'lkk') return lkk.verifyProxy(yA, yB === yA ? yB : yA, a.message,"]]],
  ["Bob's ordinary signature covers the proxy payload", [[CHALLENGE, "const s = signWithNonce(sec.xB, cert.standardPayload(message, mode), nonce());", "const s = signWithNonce(sec.xB, cert.proxyPayload(yA, message, mode), nonce());"]]],
  ["warrant hash of the wrong commitment", [[CHALLENGE, "return hx(lkk.warrantHash(GAME_WARRANT, BigInt(`0x${r}`) % P));", "return hx(lkk.warrantHash(GAME_WARRANT, BigInt(`0x${r}`) % Q));"]]],
  ["Bob's secret shown in the view", [[CHALLENGE, "    bobKey: hx(yB),\n", "    bobKey: hx(yB), bobSecret: hx(sec.xB),\n"]]],
  ["Bob signs without limit", [[CHALLENGE, "if (bobMessages.length >= MAX_BOB_SIGNATURES)", "if (bobMessages.length >= MAX_BOB_SIGNATURES + 1)"]]],
  ["helper calls without limit", [[CHALLENGE, "if (helpers > MAX_HELPER_CALLS)", "if (helpers > MAX_HELPER_CALLS + 1)"]]],
  ["forgotten sticky failure", [[CHALLENGE, "    if (failure) throw failure;\n    if (closed)", "    if (closed)"]]],
  ["any answer accepted", [[CHALLENGE, "Object.keys(obj).length === 2 && isMessage(obj.message)", "Object.keys(obj).length >= 2 && obj.message !== undefined"]]],
  ["non-hex secrets accepted", [[CHALLENGE, "/^[0-9a-f]{1,520}$/.test(v)", "/^[0-9a-z]{1,520}$/.test(v)"]]],
  ["wrong-scheme helper allowed", [[CHALLENGE, "if (id !== 'lkk') return fail(new TypeError(SCHEME_MESSAGE));", "if (id === 'muo') return fail(new TypeError(SCHEME_MESSAGE));"]]],
  ["secrets not from crypto randomness", [[CHALLENGE, "const bytes = platform.randomBytes(GAME_BYTES);", "const bytes = platform.randomBytes(GAME_BYTES + 1).slice(0, GAME_BYTES);"]]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  baselineBundle: null,
  validationCommand: 'npm run build',
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restoredBundle: null,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...TESTS, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((test) => test.status === 'failed')
    .map((test) => ({ name: test.fullName, messages: test.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };
const SKIP = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, { recursive: true, filter: (src) => !SKIP.has(src.slice(root.length + 1).split(/[\\/]/)[0]) });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  evidence.baselineBundle = productionBundle();
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = productionBundle();
    if (mutatedBundle.sha256 === evidence.baselineBundle.sha256) throw new Error(`SURVIVED BUILD HASH: ${name}`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((t) => t.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((m) => m.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((t) => t !== owner).map((t) => t.name),
      typecheckPassed: true,
      buildPassed: true,
      productionBundle: mutatedBundle,
      productionBundleChanged: true,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  requireBuild('Restoration');
  evidence.restoredBundle = productionBundle();
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed
    && evidence.restoredBundle.sha256 === evidence.baselineBundle.sha256
    && Object.entries(originals).every(([file, text]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(text)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(text));
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} challenger and checker mutations were detected by executed tests; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  const serializedEvidence = JSON.stringify(evidence, null, 2) + '\n';
  mkdirSync(join(root, 'test-results'), { recursive: true });
  mkdirSync(join(root, 'docs/evidence'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), serializedEvidence);
  writeFileSync(join(root, 'docs/evidence/student-challenge-mutations.json'), serializedEvidence);
  rmSync(temporary, { recursive: true, force: true });
}
