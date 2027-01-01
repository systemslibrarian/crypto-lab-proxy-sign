import { h, note, panelIntro } from './dom';

/** Exhibit 01: why delegate — plain language, no numbers. */
export function renderIntroPanel(root: HTMLElement): void {
  root.replaceChildren(
    panelIntro(
      'Why delegate signing?',
      'Alice signs purchase orders for her company. She is going away for a month, and Bob will sign in her place. She must not hand Bob her own signing key: with it he could sign anything as her, forever, and no one could tell his signatures from hers.',
      'A proxy signature is the alternative. Alice gives Bob a limited power to sign on her behalf. Victor, who receives a signed order, checks it against Alice’s public key and sees that it carries her authority — and, if the scheme is good, that Bob is the one who used it.',
    ),
    h('ul', { class: 'party-cols', role: 'list', 'aria-label': 'The three parties' },
      h('li', { class: 'party' }, h('p', { class: 'party-name' }, 'Alice', h('span', { class: 'party-role' }, ' — original signer')), h('p', {}, 'Owns the signing authority. Decides who may use it, for which messages, and until when.')),
      h('li', { class: 'party' }, h('p', { class: 'party-name' }, 'Bob', h('span', { class: 'party-role' }, ' — proxy signer')), h('p', {}, 'Signs on Alice’s behalf. Should be unable to go beyond what she delegated — and should be answerable for what he signs.')),
      h('li', { class: 'party' }, h('p', { class: 'party-name' }, 'Victor', h('span', { class: 'party-role' }, ' — verifier')), h('p', {}, 'Holds only public keys. Wants to know two things: did Alice authorise this, and who actually signed it?')),
    ),
    h('h3', {}, 'What this lab shows'),
    h('ol', { class: 'chain' },
      h('li', {}, 'Exhibit 02: an ordinary Schnorr signature, the building block for everything after it.'),
      h('li', {}, 'Exhibit 03: the first proxy signature scheme (Mambo, Usuda and Okamoto, 1996). Alice derives a proxy key from her own secret and gives it to Bob.'),
      h('li', {}, 'Exhibit 04: the catch. Alice can compute that proxy key too, so a valid proxy signature cannot tell you whether Bob or Alice made it — and adding a warrant and Bob’s own key, as a later scheme did, still lets Alice sign in Bob’s name.'),
      h('li', {}, 'Exhibit 05: delegation by certificate, as Boldyreva, Palacio and Warinschi pinned it down. Bob signs with his own key; Alice only certifies it. Her attempt fails.'),
      h('li', {}, 'Exhibit 06: the properties side by side, each cell measured by running the schemes.'),
      h('li', {}, 'Exhibit 07: a different kind of delegation — letting someone edit chosen parts of a message Alice already signed (sanitizable signatures).'),
    ),
    Object.assign(note('info', 'Everything runs in your browser with real arithmetic: a 2048-bit prime-order group from RFC 5114, SHA-256, and Schnorr signatures. Every verdict comes from running the verifier. Not production software — a teaching demo. The group is one RFC 8247 says SHOULD NOT be used (IKEv2 group 24), and the Schnorr encoding is this lab’s; exhibit 02 says why.'), { id: 'in-production' }),
    note('caveat', 'Not built here: threshold proxy signatures (a group of proxies that must cooperate), proxy blind and proxy ring signatures, and pairing-based schemes. Redactable signatures are described in exhibit 07 but not computed.'),
  );
}
