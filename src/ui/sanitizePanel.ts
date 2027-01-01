import { DEFAULT_MUTABLE, DOC_TEXTS, sanitizeRun } from '../sanitize/scenario';
import { checkList } from './checks';
import { abbrev, control, evidenceRetired, h, hx, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

/** Exhibit 07: sanitizable signatures (ACdMT 2005) — who may change which parts, and what the verifier can tell. */
export function renderSanitizePanel(root: HTMLElement): void {
  const boxes = DOC_TEXTS.map((t, i) => {
    const b = h('input', { type: 'checkbox', id: `sa-mut-${i}` }) as HTMLInputElement;
    b.checked = DEFAULT_MUTABLE[i];
    return h('div', { class: 'check-control' }, b, h('label', { for: `sa-mut-${i}` }, `Block ${i + 1}: ${t}`));
  });
  const target = select('sa-target', DOC_TEXTS.map((t, i) => [String(i), `Block ${i + 1}: ${t}`]), '1');
  const text = h('input', { id: 'sa-text', class: 'msg-input', type: 'text', value: 'Diagnosis: [withheld]', autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'sa-run' }, 'Sign, then change the block');
  const out = h('div', { id: 'sa-out', class: 'output', 'aria-live': 'polite' });
  const state = (): string => `${boxes.map((b) => (b.querySelector('input') as HTMLInputElement).checked).join()}|${target.value}|${text.value}`;
  let last = '';
  function render(): void {
    const mutable = boxes.map((b) => (b.querySelector('input') as HTMLInputElement).checked);
    const r = sanitizeRun(mutable, Number(target.value), text.value);
    last = state();
    const t = r.target;
    out.replaceChildren(
      h('h3', {}, 'The document the doctor signed'),
      h('ol', { class: 'plain-list', id: 'sa-original' }, ...r.original.map((b) => h('li', {}, b.text, ' ', h('span', { class: 'row-note' }, b.mutable ? '(mutable — under a chameleon hash only the records office can open differently)' : '(fixed — signed as it stands)')))),
      checkList('sa-original-checks', r.originalVerdict.checks, 'Victor’s checks on the original'),
      r.originalVerdict.ok ? verdict('pass', 'VALID — the original document.') : verdict('fail', `REJECTED — ${r.originalVerdict.reason}.`),
      h('h3', {}, r.bySanitizer ? `The records office changes block ${t + 1}` : `Someone changes fixed block ${t + 1}`),
      h('p', {}, r.bySanitizer
        ? `It uses its trapdoor to find new randomness (ρ′, δ′) so that the new text hashes to the same value. The doctor’s signature is not touched: s is still ${abbrev(r.changedSignature.sig.s)}.`
        : 'A fixed block is signed as it stands. There is no chameleon hash to open differently, so no one — the records office included — can change it and keep the signature valid.'),
      h('ol', { class: 'plain-list', id: 'sa-changed' }, ...r.changed.map((b, i) => h('li', { class: i === t ? 'row-changed' : '' }, b.text, i === t ? h('span', { class: 'row-note' }, ' (changed)') : ''))),
      checkList('sa-changed-checks', r.changedVerdict.checks, 'Victor’s checks on the changed document'),
      r.changedVerdict.ok
        ? verdict('pass', `VALID — Victor accepts the changed document. He can see that block ${t + 1} was mutable, but not whether it was changed.`)
        : verdict('fail', `REJECTED — ${r.changedVerdict.reason}. Only blocks the signer marked mutable can change.`),
      r.judge
        ? h('div', { class: 'fixture-card', id: 'sa-judge' },
            h('h3', {}, 'A dispute: the doctor goes to the judge'),
            h('p', {}, 'The doctor shows the original block and its randomness. The disputed document has a different block that opens the same chameleon-hash value.'),
            checkList('sa-judge-checks', r.judge.checks, 'The judge’s checks'),
            r.judge.sanitized ? verdict('pass', 'SANITIZED BY THE RECORDS OFFICE — only its trapdoor can open one hash value to two texts. Accountability holds.') : verdict('fail', 'NOT SHOWN — the two versions do not form a collision, so the judge cannot blame the records office.'),
          )
        : '',
      r.kr
        ? h('div', { class: 'fixture-card', id: 'sa-kr' },
            h('h3', {}, 'Why not the simplest chameleon hash?'),
            h('p', {}, 'With the Krawczyk–Rabin hash g^m · y^r, the same sanitization leaves two openings (m, r) and (m′, r′) of one value — and from those anyone computes the records office’s trapdoor x = (m′ − m)/(r − r′) mod q. Ateniese et al. use a key-exposure-free hash for exactly this reason.'),
            h('p', {}, 'Recovered x: ', h('code', {}, abbrev(r.kr.recovered))),
            r.kr.matches ? verdict('alarm', 'TRAPDOOR EXPOSED — g^x equals the records office’s public key. The doctor could now rewrite any mutable block herself and blame the office.') : verdict('fail', 'Not recovered.'),
          )
        : '',
      rawData('sa-raw', 'This run as data', {
        pkSign: hx(r.pkSign), pkSanit: hx(r.pkSanit), id: r.signature.id, original: r.original, changed: r.changed, target: t,
        R: hx(r.signature.sig.R), s: hx(r.signature.sig.s), changedS: hx(r.changedSignature.sig.s),
        openings: r.signature.openings.map((o) => (o ? { rho: hx(o.rho), delta: hx(o.delta) } : null)),
        changedOpenings: r.changedSignature.openings.map((o) => (o ? { rho: hx(o.rho), delta: hx(o.delta) } : null)),
        originalValid: r.originalVerdict.ok, changedValid: r.changedVerdict.ok, judgedSanitized: r.judge?.sanitized ?? null, krRecovered: r.kr ? hx(r.kr.recovered) : null,
      }),
    );
    const vs = out.querySelectorAll('.verdict');
    vs[1]?.setAttribute('data-verdict', r.changedVerdict.ok ? 'changed-valid' : 'changed-rejected');
    if (r.judge) vs[2]?.setAttribute('data-verdict', r.judge.sanitized ? 'judge-sanitizer' : 'judge-not-shown');
    vs[0]?.setAttribute('data-verdict', r.originalVerdict.ok ? 'original-valid' : 'original-rejected');
  }
  const retire = (): void => {
    if (out.querySelector('.verdict') && state() !== last) out.replaceChildren(evidenceRetired('The document or the change is different now, so the run above no longer applies. Press “Sign, then change the block” to run it again.'));
  };
  for (const b of boxes) b.querySelector('input')?.addEventListener('change', retire);
  target.addEventListener('change', retire);
  text.addEventListener('input', retire);
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'Delegating edits: sanitizable signatures',
      'Proxy signatures delegate the power to sign new messages. Sometimes what is needed is narrower: someone else may edit chosen parts of a message Alice already signed — a records office blacking out a diagnosis before a file is released — while everything else stays exactly as she signed it.',
      'Ateniese, Chou, de Medeiros and Tsudik (2005) do it with chameleon hashes. The signer hashes each editable block with a chameleon hash under the editor’s public key and signs the rest as is. The editor’s trapdoor opens a hash value to new text; nobody else can.',
    ),
    h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Two kinds of delegation compared', tabindex: '0' },
      h('table', { class: 'compare-table', id: 'sa-compare' },
        h('caption', {}, 'Two kinds of delegation'),
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, ''), h('th', { scope: 'col' }, 'Proxy signature (exhibits 03–05)'), h('th', { scope: 'col' }, 'Sanitizable signature (this exhibit)'))),
        h('tbody', {},
          h('tr', { 'data-row': 'delegated' }, h('th', { scope: 'row' }, 'What is delegated'), h('td', {}, 'Signing new messages, inside a message space ω'), h('td', {}, 'Specified edits to blocks of one document already signed')),
          h('tr', { 'data-row': 'fixed' }, h('th', { scope: 'row' }, 'What stays fixed'), h('td', {}, 'Nothing in the message: the proxy writes it'), h('td', {}, 'Every block the signer did not mark mutable, verified exactly as signed')),
          h('tr', { 'data-row': 'accountability' }, h('th', { scope: 'row' }, 'Accountability'), h('td', {}, 'Victor reads it from the signature: the proxy’s own certified key (BPW)'), h('td', {}, 'Victor cannot tell; a judge shown both openings decides whether the signer or the sanitizer produced a version')),
        ),
      ),
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The doctor chooses which blocks the records office may change'), ...boxes),
    h('div', { class: 'controls' },
      control('sa-target', 'Block to change', selectWrap(target)),
      control('sa-text', 'New text for that block', text),
    ),
    h('div', { class: 'action-row' }, run),
    out,
    note('info', 'What Victor can and cannot tell: he sees which blocks were mutable (this scheme has weak transparency), that every fixed block is exactly what the doctor signed, and that the doctor approved the rest being editable by the records office. He cannot tell whether a mutable block was changed: original and sanitized documents verify alike.'),
    note('caveat', 'Redactable signatures (Johnson, Molnar, Song and Wagner, 2002; Steinfeld, Bull and Zheng’s content extraction signatures, 2001) let anyone remove parts instead of letting one party change them. They are described here and in Further reading, not computed.'),
    threatModel({
      attacker: 'The records office changing a fixed block; an outsider changing any block; the doctor blaming the office for her own edit.',
      access: 'The signed document with its randomness; the office also holds its chameleon-hash trapdoor.',
      trusted: 'The judge, who compares the two openings; the hash and the group.',
      success: 'A changed document that Victor accepts outside what the doctor allowed, or a dispute the judge decides wrongly.',
      notShown: 'Strong transparency (hiding which blocks were mutable), unlinkability, or several sanitizers.',
    }),
  );
  render();
}
