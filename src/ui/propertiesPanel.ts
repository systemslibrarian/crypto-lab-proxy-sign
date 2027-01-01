import { propertyTable, SCHEME_LABELS, SCHEMES, type PropertyKey, type PropertyRow } from '../parties/scenarios';
import { h, note, panelIntro, rawData } from './dom';

/** Each row: the property in words, its source, the exhibit that shows it, and what the two answers mean. */
const ROWS: Record<PropertyKey, { label: string; source: string; exhibit: string }> = {
  verifies: { label: 'An honest proxy signature verifies against the original signer’s public key', source: 'MUO condition (iv) verifiability; BPW correctness', exhibit: 'Exhibits 03 and 05' },
  'original-cannot': { label: 'The original signer cannot make a proxy signature in the proxy’s name', source: 'BPW Definition 3.2, forgery type 2; WBZD requirement R2 (strong unforgeability)', exhibit: 'Exhibit 04' },
  'names-proxy': { label: 'Victor can tell from the signature which proxy signed', source: 'BPW’s identification algorithm ID; WBZD R3 (strong identifiability)', exhibit: 'Exhibits 04 and 05' },
  'standard-not-proxy': { label: 'The proxy’s ordinary signature cannot be passed off as a proxy signature', source: 'BPW section 4, the first attack on the naive scheme; MUO condition (v) distinguishability', exhibit: 'Exhibit 05' },
  space: { label: 'A signature on a message outside the delegated space is rejected', source: 'WBZD R5 (prevention of misuse); BPW message spaces ω', exhibit: 'Exhibits 03 and 05' },
};

/** Exhibit 06: properties per BPW, each cell measured by running the scheme. */
export function renderPropertiesPanel(root: HTMLElement): void {
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'pr-run' }, 'Run every experiment again');
  const out = h('div', { id: 'pr-out', class: 'output', 'aria-live': 'polite' });
  function render(): void {
    const rows: PropertyRow[] = propertyTable();
    out.replaceChildren(
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Property table', tabindex: '0' },
        h('table', { class: 'kat-table compare-table', id: 'pr-table' },
          h('caption', {}, 'Each cell is the outcome of running that scheme in this browser just now: ✓ held, ✕ failed.'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Property'), ...SCHEMES.map((s) => h('th', { scope: 'col' }, SCHEME_LABELS[s])))),
          h('tbody', {}, ...rows.map((r) =>
            h('tr', { 'data-row': r.key },
              h('th', { scope: 'row' }, ROWS[r.key].label, h('span', { class: 'row-note' }, `${ROWS[r.key].exhibit}. Source: ${ROWS[r.key].source}.`)),
              ...SCHEMES.map((s) => h('td', { 'data-cell': `${r.key}:${s}`, 'data-held': String(r.cells[s]) },
                h('span', { class: `pill ${r.cells[s] ? 'pill-ok' : 'pill-bad'}` }, h('span', { 'aria-hidden': 'true' }, r.cells[s] ? '✓ ' : '✕ '), r.cells[s] ? 'held' : 'failed'))),
            ))),
        ),
      ),
      rawData('pr-raw', 'The table as data', rows),
    );
  }
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'The properties, side by side',
      'Four schemes, five properties. Nothing in this table is typed in: each cell is a small experiment — an honest signature, Alice’s attempt in Bob’s name, Victor trying every registered key, Bob’s ordinary signature repackaged, a message outside the warrant — run through the scheme’s real verifier.',
      'Only delegation by certificate, done as BPW specify, holds every row.',
    ),
    h('div', { class: 'action-row' }, run),
    out,
    note('info', 'A ✓ is an observation in this run, not a proof. BPW prove their certificate scheme secure if the underlying signature is; the ✕ cells are concrete attacks that succeeded here.'),
  );
  render();
}
