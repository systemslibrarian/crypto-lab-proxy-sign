import { HONEST_MESSAGE, muoRun } from '../parties/scenarios';
import { G, Q, modPow } from '../group/group';
import { proxyPublic } from '../proxy/muo';
import { checkList } from './checks';
import { abbrev, bothSides, control, evidenceRetired, field, flowItem, h, hx, panelIntro, parties, rawData, threatModel, verdict } from './dom';

/** Exhibit 03: MUO partial delegation with three parties. */
export function renderMuoPanel(root: HTMLElement): void {
  const msg = h('input', { id: 'mu-message', class: 'msg-input', type: 'text', value: HONEST_MESSAGE, autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'mu-run' }, 'Delegate, sign and verify');
  const out = h('div', { id: 'mu-out', class: 'output', 'aria-live': 'polite' });
  let last = '';
  function render(): void {
    const r = muoRun(msg.value);
    last = msg.value;
    const encK = r.delivery.K % Q;
    out.replaceChildren(
      parties([
        { who: 'Alice', role: 'original signer', holds: ['her secret x and the random k she chose', h('span', {}, 'public key y = ', h('code', {}, abbrev(r.y)))] },
        { who: 'Bob', role: 'proxy', holds: ['the proxy key σ (secret)', h('span', {}, 'K = ', h('code', {}, abbrev(r.delivery.K)))] },
        { who: 'Victor', role: 'verifier', holds: ['Alice’s public key y', 'the signed message, the signature and K'] },
      ]),
      h('ol', { class: 'msg-list', id: 'mu-flow', 'aria-label': 'The delegation, step by step' },
        flowItem('Alice', 'Alice', 'Step 1: pick k at random, compute K = g^k and σ = x + k·enc(K) mod q, where enc(K) is K read as an integer mod q.', [['K', abbrev(r.delivery.K)], ['enc(K) = K mod q', abbrev(encK)]]),
        flowItem('Alice', 'Bob', 'Step 2: hand over (σ, K) over a secure channel.', [['σ', abbrev(r.delivery.sigma)], ['K', abbrev(r.delivery.K)]]),
        flowItem('Bob', 'Bob', `Step 3: check congruence (1), g^σ = y · K^K mod p, before accepting: ${r.proxyCheck.ok ? 'it holds' : `it fails (${r.proxyCheck.reason})`}.`, [], false, bothSides('mu-eq', 'g^σ  =?  y · K^enc(K)  (mod p)', modPow(G, r.delivery.sigma), proxyPublic(r.y, r.delivery.K))),
        flowItem('Bob', 'Victor', 'Step 4: sign the message with σ as an ordinary Schnorr secret, and send the message, (R, s) and K.', [['message', r.message], ['R', abbrev(r.ps.sig.R)], ['s', abbrev(r.ps.sig.s)], ['K', abbrev(r.ps.K)]]),
        flowItem('Victor', 'Victor', 'Step 5: compute the proxy public key y′ = y · K^enc(K) from Alice’s y and the K in the signature, then verify as usual.', [['y′', abbrev(r.yPrime)]]),
      ),
      checkList('mu-checks', r.verdict.checks, 'Victor’s checks under y′'),
      r.verdict.ok ? verdict('pass', 'VALID PROXY SIGNATURE — it verifies under y′, which only Alice’s y and K determine.') : verdict('fail', `REJECTED — ${r.verdict.reason}.`),
      h('h3', {}, 'The same signature, checked under Alice’s own key'),
      h('p', {}, 'A proxy signature is not an ordinary signature by Alice: checked against y alone, with no K, it fails. This is MUO’s distinguishability: proxy signatures use a different verification equation.'),
      checkList('mu-under-y', r.underY.checks, 'The checks under y alone'),
      r.underY.ok ? verdict('alarm', 'ACCEPTED UNDER y — a proxy signature passed as Alice’s own.') : verdict('pass', 'REJECTED UNDER y — as it should be: it is not Alice’s ordinary signature.'),
      rawData('mu-raw', 'This delegation as data', { y: hx(r.y), sigma: hx(r.delivery.sigma), K: hx(r.delivery.K), yPrime: hx(r.yPrime), message: r.message, R: hx(r.ps.sig.R), s: hx(r.ps.sig.s), valid: r.verdict.ok, validUnderY: r.underY.ok }),
    );
    out.querySelectorAll('.verdict')[0]?.setAttribute('data-verdict', r.verdict.ok ? 'valid' : 'rejected');
    out.querySelectorAll('.verdict')[1]?.setAttribute('data-verdict', r.underY.ok ? 'accepted-under-y' : 'rejected-under-y');
  }
  msg.addEventListener('input', () => {
    if (out.querySelector('.verdict') && msg.value !== last) out.replaceChildren(evidenceRetired('The message changed, so the run above no longer applies. Press “Delegate, sign and verify” to run it again.'));
  });
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'Partial delegation (Mambo–Usuda–Okamoto, 1996)',
      'The first proxy signature scheme. Alice does not give Bob her secret x. She gives him σ = x + k·enc(K), a new secret made from x and a random k, together with K = g^k. Bob signs with σ as if it were an ordinary secret key.',
      'Victor needs only Alice’s public key: from y and K he computes the public key that matches σ. So a valid proxy signature proves Alice’s involvement without Victor knowing anything about Bob.',
    ),
    h('div', { class: 'controls' }, control('mu-message', 'Message Bob signs', msg)),
    h('div', { class: 'action-row' }, run),
    out,
    field('The encoding-to-scalar map enc(K)', 'K is a 2048-bit group element; as an exponent it is the integer K reduced mod q. The paper writes K^K and works mod p − 1 in all of Z_p^*; this lab, like later analyses, works in the order-q subgroup.', { mono: false }),
    threatModel({
      attacker: 'Here, nobody: this is the scheme working as designed.',
      access: 'Victor sees y, the message, the signature and K.',
      trusted: 'The channel that carries (σ, K) to Bob is secret, as the paper requires.',
      success: 'A proxy signature verifies under y′ and not under y.',
      notShown: 'Who made the signature. Exhibit 04 shows why y′ cannot tell you.',
    }),
  );
  render();
}
