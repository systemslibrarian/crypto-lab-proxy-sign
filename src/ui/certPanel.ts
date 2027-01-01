import { ALICE_MESSAGE, CHECKED_ON, NAMES, REVOKED_ON, WARRANT, certRun, revocationRun, type CertCase, type RevCase } from '../parties/scenarios';
import type { Verdict } from '../group/checks';
import type { CertMode } from '../proxy/cert';
import { describeWarrant, fmtDate } from '../proxy/warrant';
import { checkList } from './checks';
import { abbrev, brokenBadge, control, flowItem, h, hx, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const CASES: [CertCase, string][] = [
  ['honest', 'Bob signs an order on 2027-01-15'],
  ['expired', 'Bob’s signature checked on 2027-02-04, after the warrant ends'],
  ['outside', 'Bob signs a bank transfer, outside the message space'],
  ['malformed', 'The signature’s s is sent as s + q (non-canonical)'],
  ['old-key', 'Mallory, with Bob’s stolen old laptop key, uses Bob’s certificate'],
];
const EXPECT_FAIL: Record<CertCase, string> = {
  honest: '',
  expired: 'An expired warrant fails with its dates.',
  outside: 'Bob’s signing algorithm returns ⊥ for a message outside ω; a proxy that signs anyway is still refused.',
  malformed: 'A scalar s ≥ q is not a canonical signature, even though g^(s+q) = g^s.',
  'old-key': 'The old key is still registered to Bob, but the certificate names his current key only.',
};

/** Exhibit 05: BPW delegation by certificate, its edge cases, and the naive version it replaces. */
export function renderCertPanel(root: HTMLElement): void {
  const caseSel = select('ce-case', CASES, 'honest');
  const modeSel = select('ce-mode', [['bpw', 'BPW Construction 4.1: tagged, bound to pk_A'], ['naive', 'Naive (broken): no tags, proxy does not sign pk_A']], 'bpw');
  const out = h('div', { id: 'ce-out', class: 'output', 'aria-live': 'polite' });
  function render(): void {
    const mode = modeSel.value as CertMode;
    const r = certRun(caseSel.value as CertCase, mode);
    const v = r.verdict;
    const attemptsRejected = r.aliceAttempts.every((a) => !a.verdict.ok);
    const tags = mode === 'bpw';
    out.replaceChildren(
      mode === 'naive' ? brokenBadge('BROKEN MODE — the naive certificate scheme BPW section 4 warns against. Never the default.') : '',
      h('ol', { class: 'msg-list', id: 'ce-flow', 'aria-label': 'Delegation by certificate, step by step' },
        flowItem('Bob', 'directory', 'Bob registers his own public key. The directory lists every key registered to each name; Bob also has an old laptop key there.', [['pk_B', abbrev(r.bobPk)]]),
        flowItem('Alice', 'Bob', `Alice writes a certificate: her signature on ${tags ? '00 || ' : ''}Bob || pk_B || ω, where ω = ${describeWarrant(WARRANT)}.`, []),
        flowItem('Bob', 'Victor', `Bob signs ${tags ? '01 || pk_A || M' : 'M'} with his own secret key and sends (Bob, ω, pk, certificate, signature).`, [['M', r.message], ...(r.ps ? ([['pk', abbrev(r.ps.pk)], ['s', abbrev(r.ps.sig.s)]] as [string, string][]) : [])], r.caseId === 'old-key'),
        flowItem('Victor', 'Victor', `Victor checks the certificate under Alice’s key, that pk is registered to Bob, the proxy signature under pk, and that M is in ω on ${fmtDate(r.today)}.`, []),
      ),
      v ? checkList('ce-checks', v.checks, 'Victor’s checks on the proxy signature') : h('p', {}, 'No signature was produced.'),
      v && v.ok ? verdict('pass', `VALID PROXY SIGNATURE — made with the key Alice certified for Bob, on her behalf, inside the warrant on ${fmtDate(r.today)}.`) : verdict('fail', `REJECTED — ${v?.reason ?? 'no signature'}. ${EXPECT_FAIL[r.caseId]}`),
      r.today !== r.signedOn && r.atSigning
        ? h('div', { class: 'fixture-card', id: 'ce-historical', 'data-at-signing': r.atSigning.ok ? 'valid' : 'rejected', 'data-now': v?.ok ? 'valid' : 'rejected' },
            h('h3', {}, 'Then and now: two different questions'),
            h('p', {}, `The same signature, with the same checks run as of ${fmtDate(r.signedOn)}, the day Bob signed: `, h('strong', {}, r.atSigning.ok ? 'every check passes' : `it fails too (${r.atSigning.reason})`), `. Run as of ${fmtDate(r.today)}: `, h('strong', {}, v?.ok ? 'every check passes' : 'rejected'), '.'),
            h('p', {}, '“Was Bob authorised when he signed?” and “Is Bob authorised now?” are separate policy questions. The signature carries no date, so Victor can answer the first only with a trusted timestamp; this verifier answers the second, with its own clock.'),
          )
        : '',
      h('h3', {}, 'Alice tries to sign in Bob’s name'),
      h('p', {}, `The order: “${ALICE_MESSAGE}”. Alice uses every secret she holds — only her own x.`),
      ...r.aliceAttempts.map((a, i) => h('div', { class: 'attempt' }, h('p', {}, `Attempt ${i + 1}: Alice ${a.label}.`), checkList(`ce-attempt-${i}`, a.verdict.checks, `Victor’s checks on attempt ${i + 1}`))),
      attemptsRejected ? verdict('pass', 'REJECTED — every attempt fails. Alice cannot make a proxy signature in Bob’s name without Bob’s secret key.') : verdict('alarm', 'ACCEPTED — Alice made a proxy signature in Bob’s name.'),
      h('h3', {}, 'Bob’s ordinary signature, presented as a proxy signature'),
      h('p', {}, `Bob signs “${ALICE_MESSAGE}” as an ordinary document of his own. Alice attaches her certificate and presents it as a proxy signature.`),
      checkList('ce-standard', r.standardAsProxy.checks, 'Victor’s checks on the repackaged standard signature'),
      r.standardAsProxy.ok
        ? verdict('alarm', 'ACCEPTED — Bob’s ordinary signature became a proxy signature he never made. Without domain tags, the two are the same bytes.')
        : verdict('pass', 'REJECTED — standard signatures are on 11 || M and proxy signatures on 01 || pk_A || M, so one can never pass as the other.'),
      rawData('ce-raw', 'This run as data', {
        mode, case: r.caseId, today: r.today, message: r.message, aliceY: hx(r.aliceY), bobPk: hx(r.bobPk),
        proxySignature: r.ps ? { j: r.ps.j, warrant: r.ps.warrant, pk: hx(r.ps.pk), certR: hx(r.ps.cert.R), certS: hx(r.ps.cert.s), R: hx(r.ps.sig.R), s: hx(r.ps.sig.s) } : null,
        valid: v?.ok ?? false, reason: v?.reason ?? '', signedOn: r.signedOn, atSigning: r.atSigning ? { ok: r.atSigning.ok, reason: r.atSigning.reason } : null,
        aliceAttempts: r.aliceAttempts.map((a) => ({ label: a.label, ok: a.verdict.ok, reason: a.verdict.reason })),
        standardAsProxy: r.standardAsProxy.ok,
      }),
    );
    const vs = out.querySelectorAll('.verdict');
    vs[0]?.setAttribute('data-verdict', v?.ok ? 'valid' : 'rejected');
    vs[1]?.setAttribute('data-verdict', attemptsRejected ? 'alice-rejected' : 'alice-accepted');
    vs[2]?.setAttribute('data-verdict', r.standardAsProxy.ok ? 'standard-accepted' : 'standard-rejected');
  }
  caseSel.addEventListener('change', render);
  modeSel.addEventListener('change', render);
  root.replaceChildren(
    panelIntro(
      'Delegation by certificate (Boldyreva–Palacio–Warinschi)',
      'The oldest idea, pinned down properly in 2003. Alice signs a certificate naming Bob, Bob’s own public key and the message space ω. Bob signs with his own secret key. Victor checks both signatures. Alice never holds anything that can make Bob’s signature.',
      'Details matter. BPW show the naive version is broken: every signature carries a two-bit tag (11 standard, 00 certificate, 01 proxy), and the proxy signs Alice’s public key along with the message.',
    ),
    h('div', { class: 'controls' },
      control('ce-case', 'What happens', selectWrap(caseSel), 'Each case runs a real signature through the same verifier.'),
      control('ce-mode', 'The scheme', selectWrap(modeSel), 'The naive scheme is shown only to break it.'),
    ),
    out,
    h('div', { class: 'callout callout-info', id: 'ce-lifecycle' },
      h('p', {}, h('strong', {}, 'Lifecycle terms, as this verifier uses them')),
      h('dl', { class: 'terms' },
        h('dt', {}, 'Registered key'), h('dd', {}, 'Any key the directory lists under Bob’s name — here his current key and an old laptop key. Registration says whose key it is, not that it may sign for Alice.'),
        h('dt', {}, 'Currently authorised key'), h('dd', {}, 'The one key Alice’s certificate names, inside the warrant’s window on the day Victor checks.'),
        h('dt', {}, 'Expiration'), h('dd', {}, `The warrant’s window ends on ${fmtDate(WARRANT.notAfter)}; after that the certificate authorises nothing, checked against Victor’s clock.`),
        h('dt', {}, 'Revocation'), h('dd', {}, 'Alice withdraws the certificate before it expires: she signs a record naming the certificate and the date it stops authorising, and posts it to the directory. Victor counts a record only if it verifies under her key. Run below.'),
        h('dt', {}, 'What a valid signature shows'), h('dd', {}, 'That someone holding the certified key signed a message inside ω, and that the window covers Victor’s date. Not that the key was never stolen or shared, nor that Alice still wants Bob to act for her.'),
      ),
    ),
    renderRevocation(),
    note('info', 'The warrant’s validity window is this lab’s addition: BPW’s ω is a message space only. The directory check — that pk is a key registered to Bob — makes explicit the public-key infrastructure BPW assume; without it, Alice could certify her own key under Bob’s name.'),
    note('caveat', h('span', {}, 'Not built here: threshold proxy signatures, where a group of proxies must cooperate ('), h('code', {}, '[extension] point'), ' in the certificate step — one certificate per member key). Proxy blind and proxy ring signatures and pairing-based schemes are also out of scope.'),
    threatModel({
      attacker: `Alice (against her proxy), or Mallory holding one of Bob’s retired keys.`,
      access: 'Alice: her own secret key and Bob’s ordinary signatures on documents of his. Mallory: Bob’s certificate and an old key registered to Bob.',
      trusted: `The directory of public keys, Victor’s clock for the validity window (${fmtDate(WARRANT.notBefore)} to ${fmtDate(WARRANT.notAfter)}) and for “now”, and, where one is required, the time-stamp authority.`,
      success: `A signature that Victor accepts as ${NAMES.proxy}’s proxy signature, which ${NAMES.proxy} did not make with his certified key.`,
      notShown: 'A proxy who leaks his own key, revocation records that reach Victor late (he is assumed to see every record posted by his date), and the time-stamp authority’s own key being compromised.',
    }),
  );
  render();
}

/* ── Revocation: authorised then, authorised now ─────────────────────────── */

const RV_CASES: [RevCase, string][] = [
  ['in-force', 'No revocation: Bob signs on 2027-01-15'],
  ['revoked-later', 'Bob signs on 2027-01-15; Alice revokes from 2027-01-20'],
  ['signed-after', 'Alice revokes from 2027-01-20; Bob signs on 2027-01-22 and writes that date'],
  ['backdated', 'Alice revokes from 2027-01-20; Bob signs on 2027-01-22 and writes 2027-01-15'],
  ['backdated-stamped', 'The same backdated signature, with a trusted time-stamp required'],
  ['forged-revocation', 'Mallory posts a revocation of Bob’s certificate that Alice did not sign'],
];

export const BACKDATE_CLAIM = 'Every check is green, yet Bob signed after Alice revoked him. The date in a proxy signature is the proxy’s own claim, signed with his own key. Without a trusted time-stamp on the signature, a revoked proxy can backdate, and the historical check cannot tell.';

function question(id: string, title: string, asked: string, v: Verdict, good: string, bad: string): HTMLElement {
  return h('div', { class: 'sig-card', id },
    h('h4', {}, title),
    h('p', {}, asked),
    checkList(`${id}-checks`, v.checks, `${title} — Victor’s checks`),
    v.ok ? verdict('pass', good) : verdict('fail', `${bad} — ${v.reason}.`),
  );
}

function renderRevocation(): HTMLElement {
  const sel = select('rv-case', RV_CASES, 'in-force');
  const out = h('div', { id: 'rv-out', class: 'output', 'aria-live': 'polite' });
  function render(): void {
    const r = revocationRun(sel.value as RevCase);
    const res = r.result;
    const stamped = res.signedAtSource === 'time-stamp';
    const counted = res.seen.filter((x) => x.verdict.ok && x.thisCert);
    const earliest = counted.map((x) => x.record.revokedOn).sort((a, b) => a - b)[0];
    const backdatedAndPassed = res.then.ok && earliest !== undefined && r.actuallySignedOn >= earliest;
    const events: [number, string][] = [
      [r.actuallySignedOn, r.ps.claimedOn === r.actuallySignedOn ? `Bob signs “${r.message}” and writes the date ${fmtDate(r.ps.claimedOn)}.` : `Bob signs “${r.message}” but writes the earlier date ${fmtDate(r.ps.claimedOn)}.`],
      ...r.posted.map((p): [number, string] => [REVOKED_ON, `${p.by} posts a record: certificate ${r.certId.slice(0, 12)}… revoked from ${fmtDate(p.record.revokedOn)}.`]),
      ...(r.token ? [[r.token.time, `The time-stamp authority stamps Bob’s signature with its own date, ${fmtDate(r.token.time)}.`] as [number, string]] : []),
      [r.today, `Victor checks the signature on ${fmtDate(r.today)}, inside the warrant’s window.`],
    ];
    events.sort((a, b) => a[0] - b[0]);
    out.replaceChildren(
      h('ol', { class: 'timeline', id: 'rv-timeline', 'aria-label': 'What happened, by date' },
        ...events.map(([d, t]) => h('li', {}, h('span', { class: 'tl-date' }, fmtDate(d)), ' ', t))),
      h('div', { id: 'rv-records' },
        h('h4', {}, 'Revocation records in the directory'),
        r.posted.length === 0 ? h('p', {}, 'None posted.') : '',
        ...r.posted.map((p, i) => {
          const seen = res.seen[i];
          const honoured = seen.verdict.ok && seen.thisCert;
          return h('div', { class: 'attempt', 'data-record': String(i), 'data-counted': String(honoured) },
            h('p', {}, `Record ${i + 1}, posted by ${p.by}: revoke certificate ${r.certId.slice(0, 12)}… from ${fmtDate(p.record.revokedOn)}.`),
            checkList(`rv-record-${i}`, seen.verdict.checks, `Victor’s checks on revocation record ${i + 1}`),
            honoured ? verdict('pass', 'COUNTED — signed by Alice, the issuer of this certificate.') : verdict('fail', `IGNORED — it does not verify under Alice’s key (${seen.verdict.reason}), so it revokes nothing.`),
          );
        }),
      ),
      h('div', { class: 'sig-pair', id: 'rv-questions' },
        question('rv-then', '1. Was the key authorised when the signature was made?',
          stamped ? `Asked about ${fmtDate(res.signedAt)}, the date on the trusted time-stamp (Bob wrote ${fmtDate(r.ps.claimedOn)}).` : `Asked about ${fmtDate(res.signedAt)}, the date Bob wrote into the signature.`,
          res.then, `AUTHORISED THEN — on ${fmtDate(res.signedAt)} the certificate was in force.`, 'NOT AUTHORISED THEN'),
        question('rv-now', '2. Is it authorised now?', `Asked about ${fmtDate(r.today)}, Victor’s own date.`,
          res.now, `AUTHORISED NOW — on ${fmtDate(r.today)} the certificate is in force.`, 'NOT AUTHORISED NOW'),
      ),
      backdatedAndPassed
        ? h('div', { class: 'negative-claim', id: 'rv-limit', 'data-claim': 'negative' },
            h('p', { class: 'negative-head' }, 'What revocation without a trusted time-stamp does NOT give you'),
            h('p', {}, BACKDATE_CLAIM),
            h('p', {}, `Bob really signed on ${fmtDate(r.actuallySignedOn)}; Alice’s revocation took effect on ${fmtDate(earliest)}. Question 2 still refuses the signature, because on Victor’s date the certificate is revoked.`))
        : '',
      stamped
        ? note('info', h('span', {}, `A time-stamp authority signed a hash of Bob’s whole signature with its own date, ${fmtDate(res.signedAt)}. Question 1 is asked about that date, not Bob’s, so backdating no longer works. The time-stamp shows the signature existed by that date (RFC 3161 section 1); the authority is trusted to read its clock honestly. Time-stamps are built out in `), h('a', { href: 'https://systemslibrarian.github.io/crypto-lab-timestamp-chain/' }, 'the Timestamp Chain lab'), '.')
        : '',
      rawData('rv-raw', 'This revocation run as data', {
        case: r.caseId, aliceY: hx(r.aliceY), bobPk: hx(r.bobPk), tsaY: r.tsaY === null ? null : hx(r.tsaY), message: r.message,
        certificate: { j: r.ps.j, warrant: r.ps.warrant, pk: hx(r.ps.pk), R: hx(r.ps.cert.R), s: hx(r.ps.cert.s) },
        certId: r.certId,
        signature: { claimedOn: r.ps.claimedOn, R: hx(r.ps.sig.R), s: hx(r.ps.sig.s) },
        actuallySignedOn: r.actuallySignedOn,
        records: r.posted.map((p, i) => ({ by: p.by, certId: p.record.certId, revokedOn: p.record.revokedOn, R: hx(p.record.sig.R), s: hx(p.record.sig.s), counted: res.seen[i].verdict.ok && res.seen[i].thisCert })),
        timeStamp: r.token ? { time: r.token.time, R: hx(r.token.sig.R), s: hx(r.token.sig.s) } : null,
        then: { day: res.signedAt, source: res.signedAtSource, ok: res.then.ok, reason: res.then.reason },
        now: { day: r.today, ok: res.now.ok, reason: res.now.reason },
      }),
    );
    out.querySelector('#rv-then .verdict')?.setAttribute('data-verdict', res.then.ok ? 'then-valid' : 'then-rejected');
    out.querySelector('#rv-now .verdict')?.setAttribute('data-verdict', res.now.ok ? 'now-valid' : 'now-rejected');
  }
  sel.addEventListener('change', render);
  render();
  return h('section', { class: 'fixture-card', id: 'rv', 'aria-labelledby': 'rv-title' },
    h('h3', { id: 'rv-title' }, 'Revocation: authorised then, authorised now'),
    h('p', {}, `Here Bob’s proxy signature also carries a date he writes, signed with the message (BPW’s has none; this is the lab’s addition). Alice can revoke the certificate by signing a record — the certificate’s id and the day it stops authorising — and posting it to the directory. As with a certificate revocation list (RFC 5280 section 3.3), the record carries its own signature, so the channel it came through need not be trusted. Victor checks on ${fmtDate(CHECKED_ON)} and answers two separate questions.`),
    h('div', { class: 'controls' }, control('rv-case', 'Revocation case', selectWrap(sel), `Alice’s revocation, when there is one, takes effect on ${fmtDate(REVOKED_ON)}.`)),
    out,
  );
}
