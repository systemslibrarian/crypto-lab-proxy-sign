import { schnorrRun } from '../parties/scenarios';
import { G, modPow, mulP } from '../group/group';
import { challenge } from '../group/schnorr';
import { enc } from '../group/bytes';
import { checkList } from './checks';
import { abbrev, bothSides, control, evidenceRetired, field, h, hx, note, panelIntro, rawData, threatModel, verdict } from './dom';

const DEFAULT = 'Purchase order: 40 reams of paper';

/** Exhibit 02: keygen, sign, verify — and a verifier that checks a message you can change. */
export function renderSchnorrPanel(root: HTMLElement): void {
  const msg = h('input', { id: 'sc-message', class: 'msg-input', type: 'text', value: DEFAULT, autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement;
  const checked = h('input', { id: 'sc-checked', class: 'msg-input', type: 'text', value: DEFAULT, autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'sc-run' }, 'Make a key and sign');
  const out = h('div', { id: 'sc-out', class: 'output', 'aria-live': 'polite' });
  let lastInputs = '';
  function render(): void {
    const r = schnorrRun(msg.value, checked.value);
    lastInputs = `${msg.value}\u0000${checked.value}`;
    const e = challenge(r.keys.y, r.sig.R, enc(r.checked));
    out.replaceChildren(
      h('ol', { class: 'steps', id: 'sc-steps' },
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, 'Key generation'), h('p', {}, 'A secret x, drawn at random below q, and the public key Y = g^x mod p.'), field('Y (public)', abbrev(r.keys.y))),
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, 'Signing'), h('p', {}, 'A fresh secret nonce k, the commitment R = g^k, the challenge e = H(Y, R, M), and s = k + e·x mod q. The signature is (R, s).'), field('R', abbrev(r.sig.R)), field('s', abbrev(r.sig.s))),
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, 'Verification of the message in the second box'), h('p', {}, 'The verifier recomputes e from the message it was given and compares both sides.'), bothSides('sc-eq', 'g^s  =?  R · Y^e  (mod p)', modPow(G, r.sig.s), mulP(r.sig.R, modPow(r.keys.y, e)))),
      ),
      checkList('sc-checks', r.checkedVerdict.checks, 'The verifier’s checks on the second message'),
      r.checkedVerdict.ok
        ? verdict('pass', 'VALID — the signature verifies on the message that was signed.')
        : verdict('fail', `REJECTED — ${r.checkedVerdict.reason} fails: the message checked is not the message signed.`),
      rawData('sc-raw', 'This signature as data', { y: hx(r.keys.y), message: r.message, checked: r.checked, R: hx(r.sig.R), s: hx(r.sig.s), ok: r.checkedVerdict.ok, signedOk: r.verdict.ok }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', r.checkedVerdict.ok ? 'valid' : 'rejected');
  }
  const retire = (): void => {
    if (!out.querySelector('.verdict')) return;
    if (`${msg.value}\u0000${checked.value}` === lastInputs) return;
    out.replaceChildren(evidenceRetired('The messages changed, so the verdict above no longer applies. Press “Make a key and sign” to run it again.'));
  };
  msg.addEventListener('input', retire);
  checked.addEventListener('input', retire);
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'Plain Schnorr',
      'Every scheme in this lab is built from one ordinary signature: Schnorr’s. A signer with secret x publishes Y = g^x. To sign, it commits to a random nonce, derives a challenge by hashing, and answers it with its secret. Anyone with Y can check the answer; nobody without x can produce one.',
      h('p', {}, 'Change the message in the second box after signing to see the verifier refuse it. For Schnorr forgeries and nonce reuse, see ', h('a', { href: 'https://systemslibrarian.github.io/crypto-lab-schnorr-forge/' }, 'Schnorr Forge'), '.'),
    ),
    h('div', { class: 'controls' },
      control('sc-message', 'Message the signer signs', msg),
      control('sc-checked', 'Message the verifier checks', checked, 'Edit this one to tamper with the message.'),
    ),
    h('div', { class: 'action-row' }, run),
    out,
    Object.assign(note('caveat', h('strong', {}, 'Lab adaptations, not the source papers verbatim. '), 'The group is the 256-bit prime-order subgroup of Z_p^* from RFC 5114 section 2.3 (p has 2048 bits; IKEv2 group 24). RFC 8247 section 2.4 says group 24 SHOULD NOT be used, because the seeds that generated it were never published — it is here because RFC 5114 prints test data for it, not as a recommendation. The challenge hashes the public key as well as R and the message (key-prefixed Schnorr, as in EdDSA); MUO work in all of Z_p^* mod p − 1, and BPW’s Schnorr hashes only the message and R. Every scheme after this one runs over these two choices.'), { id: 'sc-adaptations' }),
    note('info', 'Values are shortened to their first ten and last six hex digits; the raw data has them in full.'),
    threatModel({
      attacker: 'Anyone without x, choosing which message the verifier is shown.',
      access: 'The public key and one signature.',
      trusted: 'The hash behaves like a random function; the discrete logarithm in this group is hard.',
      success: 'A different message verifies under the same signature.',
      notShown: 'Attacks on Schnorr itself (nonce reuse, biased nonces): see Schnorr Forge.',
    }),
  );
  render();
}
