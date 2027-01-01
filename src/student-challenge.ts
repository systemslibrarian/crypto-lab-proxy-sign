import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createProxyGame, EXERCISES, MAX_BOB_SIGNATURES, type ExerciseId, type ProxyAnswer } from './challenge/proxy-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `def forge(oracle) -> dict:
    v = oracle.view()
    p, q, g = int(v["p"], 16), int(v["q"], 16), int(v["g"], 16)
    x = int(v["x"], 16)
    message = v["prefix"] + "500 laptops"
    if v["scheme"] == "muo":
        # You chose k, so you can recompute Bob's proxy key: sigma = x + k * (K mod q).
        K, k = int(v["K"], 16), int(v["k"], 16)
        sigma = (x + k * (K % q)) % q
        s = oracle.sign(format(sigma, "x"), message)
        return {"message": message, "signature": {"K": v["K"], "R": s["R"], "s": s["s"]}}
    if v["scheme"] == "lkk":
        # Wang-Bao-Zhou-Deng 2003: with rA = yB^-1 * g^c, yB * rA = g^c, and
        # xP = c + x * h is a proxy key for Bob that you know.
        yB = int(v["bobKey"], 16)
        c = 2026
        rA = pow(yB, -1, p) * pow(g, c, p) % p
        h = int(oracle.warrant_hash(format(rA, "x")), 16)
        xP = (c + x * h) % q
        s = oracle.sign(format(xP, "x"), message)
        return {"message": message, "signature": {"rA": format(rA, "x"), "R": s["R"], "s": s["s"]}}
    # Certificates: get Bob's ordinary signature on the order and attach your
    # certificate. Without domain tags it is also a proxy signature.
    s = oracle.bob_sign(message)
    return {"message": message, "signature": {"pk": v["bobKey"], "cert": v["cert"], "R": s["R"], "s": s["s"]}}
`;

export const PYTHON_CONTROL = `def forge(oracle) -> dict:
    # Control: sign with your own secret x and present it as Bob's proxy signature.
    v = oracle.view()
    message = v["prefix"] + "500 laptops"
    if v["scheme"] in ("muo", "lkk"):
        s = oracle.sign(v["x"], message)
        extra = {"K": v["K"]} if v["scheme"] == "muo" else {"rA": v["rA"]}
        return {"message": message, "signature": {**extra, "R": s["R"], "s": s["s"]}}
    s = oracle.proxy_sign(v["x"], message)
    return {"message": message, "signature": {"pk": v["bobKey"], "cert": v["cert"], "R": s["R"], "s": s["s"]}}
`;

export const PYTHON_STARTER = `def forge(oracle) -> dict:
    v = oracle.view()
    # Everything Alice holds, as lowercase hex strings:
    #   v["p"], v["q"], v["g"]: the group;  v["x"]: your secret;  v["y"]: your key
    #   v["bobKey"]: Bob's public key;  v["prefix"]: the warrant's messages start so
    #   muo: v["K"], v["k"] (the proxy you gave Bob);  lkk: v["rA"], v["sA"]
    #   certificates: v["cert"] = {"R", "s"}, your certificate for Bob's key
    #   v["signatureFields"]: the fields your signature dict needs
    # Helpers: oracle.sign(secret, message), oracle.proxy_sign(secret, message),
    #   oracle.certify(secret, name, key), oracle.warrant_hash(rA), oracle.bob_sign(message)
    message = v["prefix"] + "500 laptops"
    # TODO: make Victor accept this as Bob's proxy signature. This signs with your own x.
    s = oracle.sign(v["x"], message)
    if v["scheme"] == "muo":
        return {"message": message, "signature": {"K": v["K"], "R": s["R"], "s": s["s"]}}
    if v["scheme"] == "lkk":
        return {"message": message, "signature": {"rA": v["rA"], "R": s["R"], "s": s["s"]}}
    return {"message": message, "signature": {"pk": v["bobKey"], "cert": v["cert"], "R": s["R"], "s": s["s"]}}
`;

const JS_WORKED = `async function forge(oracle) {
  // The page runs Python only; this sketch covers the MUO branch. The full program is
  // src/challenge/strategies.ts.
  const v = await oracle.view();
  const q = BigInt('0x' + v.q), x = BigInt('0x' + v.x), K = BigInt('0x' + v.K), k = BigInt('0x' + v.k);
  const sigma = (x + k * (K % q)) % q;
  const message = v.prefix + '500 laptops';
  const s = await oracle.sign([sigma.toString(16), message]);
  return { message, signature: { K: v.K, R: s.R, s: s.s } };
}`;
const JS_CONTROL = `async function forge(oracle) {
  const v = await oracle.view();
  const message = v.prefix + '500 laptops';
  const s = await oracle.sign([v.x, message]);
  return { message, signature: { K: v.K, R: s.R, s: s.s } };
}`;
const starter = `async function forge(oracle) {
  const v = await oracle.view();
  const message = v.prefix + '500 laptops';
  const s = await oracle.sign([v.x, message]);
  return { message, signature: { K: v.K, R: s.R, s: s.s } };
}`;

const apiHint = 'async function forge(oracle) returns { message, signature }. await oracle.view() shows what Alice holds.';
const pythonApiHint = 'def forge(oracle) -> dict: return {"message": str, "signature": dict}. oracle.view() returns what Alice holds; oracle.bob_sign(message) returns Bob\'s ordinary signature {"R", "s"} (at most 8); oracle.sign(secret, message), oracle.proxy_sign(secret, message), oracle.certify(secret, name, key) and oracle.warrant_hash(rA) are helpers. Every number is a lowercase hex string.';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def forge(oracle) -&gt; dict</code>. It returns <code>{"message": ..., "signature": {...}}</code>: a proxy signature Victor should accept as Bob\'s.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.view()</code>. A program that starts with <code>async def</code> must write <code>await oracle.view()</code>.'],
  ['Return shapes', 'Numbers are lowercase hex strings: read one with <code>int(v["x"], 16)</code>, write one with <code>format(n, "x")</code>. Python\'s <code>pow(a, e, p)</code> and <code>pow(a, -1, p)</code> do the group arithmetic.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in big integers written as hex strings, not bytes. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'proxy-sign';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'proxy-sign';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  muo: { best: '100%', why: 'MUO partial delegation. Alice chose k, so she recomputes σ = x + k·enc(K) and signs as the proxy. The signature is a correct proxy signature under Bob’s K.', control: 'Success 0%: a signature under x alone does not verify under y · K^K.' },
  lkk: { best: '100%', why: 'LKK mixes Bob’s own secret into the proxy key, but yB enters the verification key with exponent 1. Choosing rA = yB^-1 · g^c cancels it (Wang, Bao, Zhou and Deng, ICISC 2003), leaving a key Alice knows.', control: 'Success 0%: without Bob’s xB, Alice’s x does not give xP.' },
  'cert-naive': { best: '100%', why: 'The naive certificate scheme signs M in both roles, so Bob’s ordinary signature on an order, with Alice’s certificate attached, is a proxy signature Bob never made (Boldyreva, Palacio and Warinschi, section 4).', control: 'Success 0%: Alice’s x does not make a signature under Bob’s key.' },
  cert: { best: '0%', why: 'With BPW’s tags, Bob’s ordinary signature is on 11 || M and a proxy signature must be on 01 || pk_A || M. Repackaging fails, and nothing else Alice holds signs under Bob’s key.', control: 'Success 0%.' },
};

function exercise(id: ExerciseId): StudentExercise<ProxyAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `You are Alice, the original signer, in ${ex.label}. You delegated to Bob. Make Victor accept a proxy signature by Bob on an order Bob never signed.`,
    inputHint: 'oracle.view() returns Alice’s secret and everything she sent Bob; oracle.bob_sign(message) returns Bob’s ordinary signature on a document.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: `Success rate = games in which Victor’s real verifier accepts your signature as Bob’s proxy signature ÷ games. Each game draws new keys. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: `Each game draws fresh keys for Alice and Bob in the 2048-bit RFC 5114 group and runs the real delegation. Bob signs up to ${MAX_BOB_SIGNATURES} ordinary documents for you, but never a proxy signature.`,
      budget: `At most ${MAX_BOB_SIGNATURES} calls of oracle.bob_sign and 64 helper calls in each game.`,
      predict: 'Before you run: in which schemes can the original signer sign in the proxy’s name, and which single design choice stops her?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Recompute the proxy key, cancel Bob’s key, or repackage his signature',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: sign with your own key',
        prediction: e.control,
        explanation: 'The control shows that Alice’s own key is not enough by itself: every win comes from a property of the scheme, not from the verifier being lax.',
      },
    },
    createGame: () => createProxyGame(id),
  };
}

export const proxyExercises: readonly StudentExercise<ProxyAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountProxyChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: proxyExercises,
    kind: 'Forge',
    level: 'Advanced',
    goal: 'Play the original signer: write a Python program that makes a proxy signature Victor accepts as Bob’s, on an order Bob never signed — and find out which scheme stops you.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'A proxy signature should show that Bob signed on Alice’s behalf. You are Alice. You hold your own secret and everything you sent Bob, and you can ask Bob to sign ordinary documents. Four schemes; in each, try to sign an order in Bob’s name.',
    rules: 'Your program may call oracle.view(), oracle.bob_sign(message) at most 8 times, and the helpers at most 64 times, and must return {"message": str, "signature": dict}. You win when Victor’s verifier accepts it as Bob’s proxy signature. A bad argument, too many calls, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, with new keys. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, the calls you made and whether Victor accepted your signature.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each scheme whether Alice can sign in Bob’s name.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'Explain why mixing Bob’s own secret into the proxy key (LKK) did not stop Alice.',
        'Exhibit 06 measures the same properties. Say which design choice in BPW’s certificate scheme each attack runs into.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what makes a proxy signature attributable.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-proxy-sign/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'proxy-sign-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'proxy-sign-original-signer-experiment.json',
    onMount: adaptQuickReference,
  });
}
