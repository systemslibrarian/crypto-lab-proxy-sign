import { ALICE_MESSAGE, flawRun, type FlawRun } from '../parties/scenarios';
import { fmtDate } from '../proxy/warrant';
import { checkList } from './checks';
import { abbrev, control, evidenceRetired, h, hx, panelIntro, rawData, threatModel, verdict } from './dom';

export const NEGATIVE_CLAIM = 'Every signature here verifies. In partial delegation that is the problem: a valid proxy signature cannot tell you whether the proxy or the original signer made it.';

function sigCard(id: string, title: string, message: string, rows: FlawRun['bobVerdict'], fields: [string, string][]): HTMLElement {
  return h('section', { class: 'sig-card', id, 'aria-label': title },
    h('h3', {}, title),
    h('p', {}, 'Message: ', h('q', { 'data-field': `${id}-message` }, message)),
    ...fields.map(([k, v]) => h('p', {}, `${k} `, h('code', {}, v))),
    checkList(`${id}-checks`, rows.checks, `Victor’s checks: ${title}`),
  );
}

/** Exhibit 04: the flaw — the negative-claim fixture, the LKK patch broken, and certificates beside it. */
export function renderFlawPanel(root: HTMLElement): void {
  const msg = h('input', { id: 'fl-message', class: 'msg-input', type: 'text', value: ALICE_MESSAGE, autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'fl-run' }, 'Alice signs in Bob’s place');
  const out = h('div', { id: 'fl-out', class: 'output', 'aria-live': 'polite' });
  let last = '';
  function render(): void {
    const r = flawRun(msg.value);
    last = msg.value;
    const all = [...r.bobVerdict.checks, ...r.aliceVerdict.checks].every((c) => c.ok && c.enforced);
    const lkkAll = [...r.lkk.bobVerdict.checks, ...r.lkk.aliceVerdict.checks].every((c) => c.ok && c.enforced);
    const certRejected = r.cert.attempts.every((a) => !a.verdict.ok);
    out.replaceChildren(
      h('section', { class: 'fixture-card', id: 'fl-fixture', 'aria-labelledby': 'fl-fixture-title' },
        h('h3', { id: 'fl-fixture-title' }, 'Two proxy signatures under one delegation'),
        h('p', {}, `Alice delegated to Bob with K = ${abbrev(r.K)}. Bob signed one order. Then Alice, who still knows x and k, recomputed σ = x + k·enc(K) herself and signed another. Victor checks both exactly as in exhibit 03.`),
        h('div', { class: 'sig-pair' },
          sigCard('fl-bob', 'Signature 1 — made by Bob', r.bobMessage, r.bobVerdict, [['K', abbrev(r.bobSig.K)], ['s', abbrev(r.bobSig.sig.s)]]),
          sigCard('fl-alice', 'Signature 2 — made by Alice', r.aliceMessage, r.aliceVerdict, [['K', abbrev(r.aliceSig.K)], ['s', abbrev(r.aliceSig.sig.s)]]),
        ),
        all
          ? verdict('alarm', 'VALID — AND UNATTRIBUTABLE. Both signatures pass every check, under the same y′. Nothing Victor receives says which of the two Bob made.')
          : verdict('fail', `A CHECK FAILED: ${r.aliceVerdict.reason || r.bobVerdict.reason}.`),
        all ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-head' }, 'What partial delegation does NOT give you'), h('p', {}, NEGATIVE_CLAIM)) : '',
        h('p', {}, 'Mambo, Usuda and Okamoto say as much: their unforgeability condition reads “besides an original signer, only a designated proxy signer” can sign. The scheme is called proxy-unprotected.'),
      ),
      h('section', { class: 'fixture-card', id: 'fl-lkk', 'aria-labelledby': 'fl-lkk-title' },
        h('h3', { id: 'fl-lkk-title' }, 'A patch: a signed warrant and Bob’s own key (the LKK scheme)'),
        h('p', {}, `Later schemes mix the proxy’s own secret into the proxy key. In the Lee–Kim–Kim scheme Alice Schnorr-signs a warrant (messages starting “${r.lkk.delegation.warrant.prefix}”, valid to ${fmtDate(r.lkk.delegation.warrant.notAfter)}) and Bob’s proxy key is xP = sA + xB — Alice never learns xB. Victor verifies under yP = yB · rA · yA^h.`),
        h('p', {}, 'Wang, Bao, Zhou and Deng (ICISC 2003) showed Alice can still sign in Bob’s name: she picks a random c and the commitment rA = yB^-1 · g^c. Then yB · rA = g^c, and xP = c + xA·h is a valid proxy key for Bob that she knows. This exhibit runs that attack.'),
        h('div', { class: 'sig-pair' },
          sigCard('fl-lkk-bob', 'LKK signature 1 — made by Bob', r.bobMessage, r.lkk.bobVerdict, [['rA', abbrev(r.lkk.bobSig.rA)]]),
          sigCard('fl-lkk-alice', 'LKK signature 2 — made by Alice', r.aliceMessage, r.lkk.aliceVerdict, [['rA = yB^-1 · g^c', abbrev(r.lkk.aliceSig.rA)]]),
        ),
        lkkAll ? verdict('alarm', 'VALID — AND FRAMED. Alice’s forgery passes every check and names Bob’s key. The warrant did not stop her.') : verdict('fail', `A CHECK FAILED: ${r.lkk.aliceVerdict.reason || r.lkk.bobVerdict.reason}.`),
      ),
      h('section', { class: 'fixture-card', id: 'fl-cert', 'aria-labelledby': 'fl-cert-title' },
        h('h3', { id: 'fl-cert-title' }, 'The same attempt under delegation by certificate (exhibit 05)'),
        h('p', {}, 'Here Bob signs with his own key and Alice only certifies it. Alice tries to sign the same order in Bob’s name with every secret she holds:'),
        h('ul', { class: 'plain-list', role: 'list', id: 'fl-cert-attempts' }, ...r.cert.attempts.map((a, i) => h('li', { 'data-attempt': String(i), 'data-ok': String(a.verdict.ok) }, h('span', { 'aria-hidden': 'true' }, a.verdict.ok ? '⚠ ' : '✕ '), `Alice ${a.label}: ${a.verdict.ok ? 'ACCEPTED' : `rejected — ${a.verdict.reason} fails`}.`))),
        certRejected ? verdict('pass', 'REJECTED — without Bob’s secret key, Alice cannot make a proxy signature in his name.') : verdict('alarm', 'ACCEPTED — Alice made a certificate-mode proxy signature in Bob’s name.'),
      ),
      rawData('fl-raw', 'Both delegations as data', {
        y: hx(r.y), K: hx(r.K),
        bob: { message: r.bobMessage, R: hx(r.bobSig.sig.R), s: hx(r.bobSig.sig.s), K: hx(r.bobSig.K), valid: r.bobVerdict.ok },
        alice: { message: r.aliceMessage, R: hx(r.aliceSig.sig.R), s: hx(r.aliceSig.sig.s), K: hx(r.aliceSig.K), valid: r.aliceVerdict.ok },
        lkk: { yA: hx(r.lkk.yA), yB: hx(r.lkk.yB), warrant: r.lkk.delegation.warrant, aliceRA: hx(r.lkk.aliceSig.rA), aliceR: hx(r.lkk.aliceSig.sig.R), aliceS: hx(r.lkk.aliceSig.sig.s), bobRA: hx(r.lkk.bobSig.rA), valid: r.lkk.aliceVerdict.ok },
        certAttempts: r.cert.attempts.map((a) => ({ label: a.label, ok: a.verdict.ok, reason: a.verdict.reason })),
      }),
    );
    const verdicts = out.querySelectorAll('.verdict');
    verdicts[0]?.setAttribute('data-verdict', all ? 'valid-and-unattributable' : 'failed');
    verdicts[1]?.setAttribute('data-verdict', lkkAll ? 'valid-and-framed' : 'failed');
    verdicts[2]?.setAttribute('data-verdict', certRejected ? 'cert-rejected' : 'cert-accepted');
  }
  msg.addEventListener('input', () => {
    if (out.querySelector('.verdict') && msg.value !== last) out.replaceChildren(evidenceRetired('The message changed, so the signatures above no longer apply. Press “Alice signs in Bob’s place” to run it again.'));
  });
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'The flaw: the original signer can be the proxy',
      'In partial delegation Alice computes σ. She picked k, so she can compute σ again whenever she likes — and sign anything as “the proxy”. The signature verifies, because it is a correct proxy signature. What is missing is any way to tell who used the proxy key.',
      'Type the order Alice wants to pass off as Bob’s, then run it.',
    ),
    h('div', { class: 'controls' }, control('fl-message', 'Message Alice signs as the proxy', msg)),
    h('div', { class: 'action-row' }, run),
    out,
    threatModel({
      attacker: 'Alice, the original signer, acting against her own proxy.',
      access: 'Her secret x, the k she chose (MUO) or c (LKK), and Bob’s public key — all things she legitimately has.',
      trusted: 'Victor’s verification code, the group and the hash.',
      success: 'A signature Alice made verifies as a proxy signature by Bob.',
      notShown: 'That Bob is honest: the same ambiguity lets a dishonest Bob claim Alice made his signatures.',
    }),
  );
  render();
}
