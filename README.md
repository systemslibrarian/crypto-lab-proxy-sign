# Proxy Sign

**Proxy signatures · MUO partial delegation · delegation by certificate**

Browser-based proxy signatures — Mambo–Usuda–Okamoto partial delegation, the Lee–Kim–Kim warrant scheme and Boldyreva–Palacio–Warinschi certificates side by side, with real Schnorr in a 2048-bit group, sanitizable signatures, signed revocation, and a revoked proxy backdating past every check until a trusted time-stamp stops it

## What It Is

A proxy signature lets Alice (the original signer) delegate signing to Bob (the proxy), so that a
verifier, Victor, can check that a message carries Alice's authority — and, in a good scheme, that
Bob is the one who used it. Delegating is easy to get wrong. In **partial delegation** (Mambo, Usuda
and Okamoto, ACM CCS 1996) Alice computes the proxy key σ = x + k·enc(K) herself, so she can also
produce "proxy" signatures, and a valid one cannot say who made it. A secure scheme needs the proxy's
own secret key in every proxy signature: **delegation by certificate** as Boldyreva, Palacio and
Warinschi pin it down (Construction 4.1), where Alice only certifies Bob's own public key and Bob
signs with his own secret.

This lab runs both, with Alice, Bob and Victor as separate modules, over real **Schnorr signatures in
the 256-bit prime-order subgroup of the 2048-bit RFC 5114 §2.3 group**, with SHA-256. It also runs
the Lee–Kim–Kim scheme, which mixes Bob's secret into the proxy key, and the Wang–Bao–Zhou–Deng
forgery that still lets Alice sign in Bob's name; BPW's naive certificate scheme and its attack; and,
as a second kind of delegation, **sanitizable signatures** (Ateniese, Chou, de Medeiros and Tsudik,
ESORICS 2005) built on the key-exposure-free AdM chameleon hash.

Security model: the adversary is the original signer acting against her proxy (or a thief with one of
the proxy's retired keys, or a revoked proxy who backdates); the verifier, the directory of public
keys, the group and the hash are trusted, and so is the time-stamp authority where one is required. What is real: every key, signature, hash and verification. What is modelled: the parties run
in one page, the "secure channel" is a function call, and the directory is a map. **Not production
software — a teaching demo.**

## Exhibits

1. **Why delegate** — plain language: three parties, what each holds, what the lab will show.
2. **Plain Schnorr** — key generation, signing and verification, both sides of g^s = R·Y^e computed;
   change the checked message and watch it fail. (Nonce attacks: see Schnorr Forge.) A visible note
   labels the group (RFC 5114 §2.3, IKEv2 group 24, which RFC 8247 §2.4 says SHOULD NOT be used) and
   the key-prefixed challenge as lab adaptations, not the source papers verbatim.
3. **Partial delegation (MUO 1996)** — Alice derives (σ, K), Bob checks congruence (1) g^σ = y·K^K,
   signs with σ, and Victor verifies under y′ = y·K^K — and not under y alone.
4. **The flaw** — Alice recomputes σ and signs: **VALID — AND UNATTRIBUTABLE** (the negative-claim
   fixture). Then the LKK patch — a signed warrant and Bob's own key — broken by the WBZD 2003
   forgery (**VALID — AND FRAMED**), and the same attempt under certificates, rejected.
5. **Delegation by certificate (BPW)** — the certificate 00‖j‖pk_j‖ω, the proxy signature on
   01‖pk_A‖M with Bob's own key; edge cases (expired warrant, message outside ω, s ≥ q, a thief with
   Bob's old registered key), Alice's attempts, and the naive scheme (marked broken) where Bob's
   ordinary signature becomes a proxy signature. Lifecycle terms are defined on the page — registered
   key, currently authorised key, expiration, revocation — and the expired case shows the same
   signature passing every check as of the day Bob signed and failing as of Victor's date.
   **Revocation** is built: Alice signs a record (the certificate's id and the date it stops
   authorising, tag 10) and posts it to the directory; Victor counts it only if it verifies under her
   key, so a forged record revokes nothing. Bob's signature here carries a date he writes, and Victor
   answers two questions separately: *was the key authorised when the signature says it was made?*
   and *is it authorised now?* A revoked Bob who backdates passes the first with every check green
   (the second negative claim); with a trusted time-stamp required, the first is asked about the
   stamp's date and fails. Six cases: in force, revoked later, signed after revocation, backdated,
   backdated with a time-stamp, and a forged revocation.
6. **Properties** — four schemes × five properties, every cell measured by running the scheme.
7. **Sanitizable signatures** — the signer marks mutable blocks; the sanitizer changes one with its
   chameleon-hash trapdoor and the signature still verifies; a fixed block cannot change; a judge
   names the sanitizer; and the Krawczyk–Rabin hash is shown handing the signer the sanitizer's key.
   A comparison table sets it beside proxy signatures: signing new messages versus editing specified
   blocks of one signed document, what stays fixed, and accountability as its own row.
8. **Challenge** — `def forge(oracle) -> dict:` in Python: play Alice and sign in Bob's name.

## When to Use It

- To see why a proxy signature must involve the proxy's own secret key.
- To see why "add a warrant" and "mix in the proxy's key" are not enough on their own.
- To see what domain separation and binding the original signer's key buy in BPW's scheme.
- To see what a sanitizable signature lets an editor change, and what a verifier can still tell.
- **Do NOT** use partial delegation (MUO) where you need to know who signed: exhibit 04.
- **Do NOT** use the RFC 5114 group in new designs: RFC 8247 says it SHOULD NOT be used in IKEv2.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-proxy-sign/ — delegate, verify, sign as the original
signer, break the naive certificate scheme, edit a sanitizable document, and write your own attack.

## What Can Go Wrong

Delegating signing power is easy to get wrong. In partial delegation the original signer computes the
proxy key, so a "proxy" signature cannot show who made it. A secure scheme needs the proxy's own
secret key in every proxy signature — and even then, untagged signatures let an ordinary signature
pass as a proxy signature, and a certificate that does not bind one key lets a retired key sign.

## Real-World Usage

Only what the cited sources state:

- Mambo, Usuda and Okamoto (1996) motivate proxy signatures with an employee whose secretary answers
  signed mail during a trip, and a software company whose programmers sign its programs.
- Boldyreva, Palacio and Warinschi (introduction and section 4 of the ePrint version) list
  applications discussed in the literature — distributed systems, grid computing, mobile agents,
  distributed shared object systems, global distribution networks and mobile communications — and
  call delegation by certificate convenient for implementation because of its simplicity and generality.
- Ateniese, Chou, de Medeiros and Tsudik (2005) motivate sanitizable signatures with medical records
  (HIPAA), multicast and database applications, and secure routing.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-proxy-sign/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # derived KATs reproduce + native Python kit
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 57 tests in 8 files** — RFC 5114 A.3 known answers; SHA-256 against
  node:crypto up to five blocks; hash-to-scalar, Schnorr, MUO, LKK and WBZD, BPW payloads and
  signatures, AdM and KR chameleon hashes against vectors derived by an independent Python script;
  acceptance checks A (100 seeded delegations), B and C; every fail-closed path by name; invariant 2;
  the expired signature as of its signing day and of Victor's date (review P1); revocation (ten tests: Python-derived KATs for the certificate id, the record, the dated payload and the time-stamp; forged, re-dated, Bob-signed and other-certificate records refused; the inclusive revocation day; backdating; the time-stamp, missing, self-made or covering another signature); the Challenge game, its fail-closed paths and its shared fixtures; randomness; the reading list.
- **Known-answer sources:** none of the proxy or sanitizable-signature papers prints a test value
  (recorded paper by paper in [docs/kat-sources.md](docs/kat-sources.md)); RFC 5114's Appendix A.3
  does. Other vectors come from `scripts/derive_kats.py` (`src/kat/derived-vectors.json`).
- **Native Python kit: 16 tests** — the RFC 5114 group, eight of the page's games rebuilt with the same
  views, answers and verdicts, the worked program, control and starter, limits and sticky failure, an
  oracle with six methods and nothing else in a separate process, async programs, the 4-second limit
  and the `run_game.py` command. Passes on Python 3.13 and 3.14.
- **Claims suite (Playwright): 28 tests** — thirteen displayed-claim tests that re-derive the page from the
  JSON each exhibit publishes with BigInt and node:crypto written in the test (Schnorr, MUO, the
  negative-claim fixture, LKK, certificates and every edge case, the property table against the
  papers, sanitizable signatures and the KR trapdoor, and the three review checks of 2027-01-01: the lifecycle terms and the expired signature re-verified on both dates, the lab-adaptations and RFC 8247 notes, and the two-kinds-of-delegation table; then revocation: every case re-derived with the test's own SHA-256 and Schnorr, the backdating fixture, and the labels and announcements), the reading section, and 14 Challenge tests.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA plus arithmetic and non-text
  contrast, reflow at 380px, scroll-region and focus oracles over every driven state, dark and light.
- **Maintenance controls: 12 tests**, plus 2 publish-request and 6 runner-pin tests.
- **Mutation ledgers: 48 of 48 killed** — 35 in `scripts/mutate.mjs` (the brief's five: σ without K,
  no certificate check, a certificate without the proxy key, a challenge without the public key, a
  proxy key derived from the original's secret; then the directory check, the tags, the message space,
  the validity window, s ≥ q, the subgroup check, the WBZD term, the MUO key, both §4.1d bites, the
  chameleon collision, the judge, fixed blocks, KR extraction, congruence (1), an accessibility
  bite, and four from the review: the then-and-now check run on the wrong date, the lifecycle terms, the
  adaptations note and the accountability row dropped; and ten for revocation: a record counted unverified, the record's date or the proxy's date unsigned, a record revoking any certificate, the revocation day off by one, question 1 asked on Victor's date, the time-stamp's date ignored or its signature unchecked, the backdating limitation dropped, the control's name lost) and 13 in `mutations/check-student-challenge.mjs`. Evidence: `mutations/observed.json`,
  `docs/evidence/student-challenge-mutations.json`.

## Exact encodings

- Group element: 256 bytes big-endian. Scalar: 32 bytes big-endian. String: UTF-8. `lp(x)` = 4-byte
  big-endian length, then x.
- Hash to scalar: input = lp("crypto-lab-proxy-sign/v1") ‖ lp(tag) ‖ lp(field)…; value =
  (SHA-256(0x00 ‖ input) ‖ SHA-256(0x01 ‖ input)) mod q.
- Schnorr: e = H("schnorr", Y, R, M); s = k + e·x mod q; signature (R, s).
- MUO: enc(K) = K mod q; σ = x + k·enc(K) mod q; y′ = y·K^enc(K) mod p.
- LKK: h = H("lkk-warrant", ω, rA); sA = kA + xA·h; yP = yB·rA·yA^h.
- ω = lp(prefix) ‖ u32(notBefore) ‖ u32(notAfter), dates as YYYYMMDD.
- BPW: standard 0x03 ‖ M; certificate 0x00 ‖ lp(j) ‖ lp(pk_j) ‖ lp(ω); proxy 0x01 ‖ lp(pk_i) ‖ lp(M).
  Naive: j ‖ pk_j ‖ ω (length-prefixed) and M, untagged.
- Revocation (lab adaptation): certificate id = SHA-256(certificate payload ‖ R ‖ s); record 0x02 ‖
  lp(id) ‖ u32(revokedOn), signed by the original; dated proxy signature on 0x01 ‖ lp(pk_i) ‖ lp(M) ‖
  u32(claimedOn); time-stamp on lp("time-stamp") ‖ lp(SHA-256(dated payload ‖ R ‖ s)) ‖ u32(time).
- AdM chameleon hash: e = H("adm-ch", m, ρ as 32 bytes); CH = ρ − (y^e·g^δ mod p) mod q; block input
  m = lp(ID) ‖ u32(i) ‖ text. KR: CH = g^H("kr-ch", m)·y^r mod p.
- Sanitizable payload: lp("sanitizable") ‖ lp(ID) ‖ u32(t) ‖ lp(pk_sanit) ‖ per block lp(0x01 ‖ CH) or
  lp(0x00 ‖ u32(i) ‖ text).

## Claim-to-evidence table

The full table — claim, execution mode, evidence, source, interpretation limit — is in
[claims.md](claims.md).

## Negative claim

> Every signature here verifies. In partial delegation that is the problem: a valid proxy signature cannot tell you whether the proxy or the original signer made it.

Evidence fixture (exhibit 04): Bob's MUO proxy signature and one Alice made by recomputing σ both
pass every check under the same y′ — **VALID — AND UNATTRIBUTABLE** — and the claims suite re-verifies
both outside the page. Beside it, Alice's attempt under delegation by certificate is rejected.

A second, scoped to exhibit 05's revocation:

> Every check is green, yet Bob signed after Alice revoked him. The date in a proxy signature is the proxy’s own claim, signed with his own key. Without a trusted time-stamp on the signature, a revoked proxy can backdate, and the historical check cannot tell.

Evidence fixture (exhibit 05, "backdated"): Alice revokes from 2027-01-20; Bob signs on 2027-01-22
and writes 2027-01-15. Question 1 passes all six checks; question 2 (2027-01-25) refuses it. With a
trusted time-stamp required, question 1 is asked about the stamp's date, 2027-01-22, and fails.

The review of 2027-01-01 and what changed: [docs/review-2027-01-01.md](docs/review-2027-01-01.md).

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md); decisions in [docs/decisions.md](docs/decisions.md);
accuracy findings in [docs/accuracy-findings.md](docs/accuracy-findings.md); DOI checks in
[docs/doi-verification.json](docs/doi-verification.json). The catalog's grouping called this
"Signature Zoo"; the name was dropped because the lab implements one family, proxy signatures, plus
the sanitizable extension. The published attack reproduced is EP2003-0196 (Wang, Bao, Zhou and Deng,
section 3.1); EP2003-0200's conversion needs a Schnorr challenge without the public key and is not.

## Performance

Everything runs on the main thread. A 2048-bit exponentiation with a 256-bit exponent takes about a
millisecond; the heaviest exhibit (the property table) runs a few hundred of them in well under a
second.

## Non-goals

Threshold proxy signatures (marked `[extension] point` in the certificate step), proxy blind and proxy
ring signatures, pairing-based schemes, online status checking (OCSP) and revocation lists that reach Victor late, the time-stamp authority's own key being compromised, and redactable signatures (described, not computed).

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The signature underneath.** C. P. Schnorr, “Efficient Signature Generation by Smart Cards,” Journal of Cryptology 4(3), 1991, pp. 161–174. [doi:10.1007/BF00196725](https://doi.org/10.1007/BF00196725). Plain Schnorr: The signature every scheme here is built on: commit to g^r, hash the commitment with the message, answer with r + e·x mod q. Section 2 also notes it works in any group where discrete logarithms are hard.
- **The group.** M. Lepinski and S. Kent, “Additional Diffie-Hellman Groups for Use with IETF Standards,” RFC 5114, January 2008. [doi:10.17487/RFC5114](https://doi.org/10.17487/RFC5114). Plain Schnorr: The group: section 2.3 gives the 2048-bit prime p, the 256-bit prime q dividing p − 1 and a generator of order q; Appendix A.3 gives the key pairs and shared secret the unit tests reproduce.
- **Proxy signatures.** Masahiro Mambo, Keisuke Usuda and Eiji Okamoto, “Proxy Signatures for Delegating Signing Operation,” ACM CCS 1996, pp. 48–57. [doi:10.1145/238168.238185](https://doi.org/10.1145/238168.238185). Partial delegation: Section 3.1, the Basic Protocol: σ = s + k·K from the original’s secret s, checked by the proxy with congruence (1), g^σ = v·K^K, and verified under v′ = v·K^K. Section 2 classifies full delegation, partial delegation and delegation by warrant. The flaw: Section 2, condition (i): besides the original signer, only the designated proxy can create a proxy signature — the paper itself leaves the original able to sign as the proxy. The properties: Section 2 lists the original conditions: unforgeability, verifiability, distinguishability, identifiability and undeniability. Challenge: The first exercise: the original signer recomputes the proxy key it issued.
- **The warrant patch, broken.** Guilin Wang, Feng Bao, Jianying Zhou and Robert H. Deng, “Security Analysis of Some Proxy Signatures,” ICISC 2003, LNCS 2971, 2004, pp. 305–319. [doi:10.1007/978-3-540-24691-6_23](https://doi.org/10.1007/978-3-540-24691-6_23). The flaw: Section 3.1 reviews the Schnorr-based Lee–Kim–Kim scheme, with a signed warrant and the proxy’s own key, and gives the original signer’s forgery this exhibit runs: rA = yB^-1·g^c. The properties: Section 1 restates them as requirements R1 to R5, strong unforgeability and prevention of misuse included, and shows four schemes of the time miss them. Challenge: The second exercise: the original signer cancels the proxy’s own key in the verification key with a chosen commitment.
- **Delegation by certificate, done right.** Alexandra Boldyreva, Adriana Palacio and Bogdan Warinschi, “Secure Proxy Signature Schemes for Delegation of Signing Rights,” Journal of Cryptology 25(1), 2012, pp. 57–115 (sections cited from the ePrint version 2003/096). [doi:10.1007/s00145-010-9082-x](https://doi.org/10.1007/s00145-010-9082-x). Delegation by certificate: Section 4, Construction 4.1: delegation by certificate with the tags 11, 00 and 01 and the designator’s key inside the proxy signature, and the naive version’s two attacks this exhibit shows broken. Theorem 4.2: secure whenever the underlying signature is. The properties: Section 3.2, Definition 3.2: the security notion the table’s rows are measured against — a proxy signature on behalf of an original signer who never designated that proxy for that message is a forgery. Challenge: The last two exercises: the naive certificate scheme, where an ordinary signature passes as a proxy signature, and the tagged construction of their section 4, where it does not.
- **Revocation lists.** D. Cooper, S. Santesson, S. Farrell, S. Boeyen, R. Housley and W. Polk, “Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile,” RFC 5280, May 2008. [doi:10.17487/RFC5280](https://doi.org/10.17487/RFC5280). Delegation by certificate: Section 3.3: a certificate revocation list is signed by its issuer and may be passed on through untrusted servers, each revoked certificate named by its serial number; section 5.1.2.6 gives each entry the date the revocation occurred. The revocation records here follow that shape, with a hash of the certificate in place of a serial number.
- **Trusted time-stamps.** C. Adams, P. Cain, D. Pinkas and R. Zuccherato, “Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP),” RFC 3161, August 2001. [doi:10.17487/RFC3161](https://doi.org/10.17487/RFC3161). Delegation by certificate: Section 1: a time-stamp shows that a datum existed before a given time, which can show that a signature was applied before its certificate was revoked — the check that stops the backdating shown here.
- **Sanitizable signatures.** Giuseppe Ateniese, Daniel H. Chou, Breno de Medeiros and Gene Tsudik, “Sanitizable Signatures,” ESORICS 2005, LNCS 3679, pp. 159–177. [doi:10.1007/11555827_10](https://doi.org/10.1007/11555827_10). Sanitizable signatures: Section 3 defines immutability, privacy, accountability and weak and strong transparency; section 4.2 is the construction this exhibit runs, a chameleon hash on each mutable block; section 4.3 explains why the Krawczyk–Rabin hash exposes the sanitizer’s key.
- **A chameleon hash that keeps its key.** Giuseppe Ateniese and Breno de Medeiros, “On the Key Exposure Problem in Chameleon Hashes,” SCN 2004, LNCS 3352, 2005, pp. 165–179. [doi:10.1007/978-3-540-30598-9_12](https://doi.org/10.1007/978-3-540-30598-9_12). Sanitizable signatures: Section 4: the twin Nyberg–Rueppel chameleon hash this exhibit uses, r − (y^e·g^s mod p) mod q, and its collision algorithm, which never reveals the trapdoor.
- **Chameleon hashes.** Hugo Krawczyk and Tal Rabin, “Chameleon Hashing and Signatures,” Cryptology ePrint Archive, Report 1998/010. [eprint.iacr.org/1998/010](https://eprint.iacr.org/1998/010). Sanitizable signatures: Chameleon hashing introduced: g^m·y^r, whose trapdoor holder finds collisions — and whose collisions give away the trapdoor, as the last panel of this exhibit computes.
- **Redactable signatures.** Robert Johnson, David Molnar, Dawn Song and David Wagner, “Homomorphic Signature Schemes,” CT-RSA 2002, LNCS 2271, pp. 244–262. [doi:10.1007/3-540-45760-7_17](https://doi.org/10.1007/3-540-45760-7_17). Sanitizable signatures: Redactable signatures, described here but not computed: anyone may delete parts of a signed message and still present a valid signature, with a construction from a tree of hashes.
- **Content extraction.** Ron Steinfeld, Laurence Bull and Yuliang Zheng, “Content Extraction Signatures,” ICISC 2001, LNCS 2288, 2002, pp. 285–304. [doi:10.1007/3-540-45861-1_22](https://doi.org/10.1007/3-540-45861-1_22). Sanitizable signatures: Content extraction signatures, described here but not computed: the owner of a signed document reveals only chosen parts to a verifier, with commitments to each part signed together.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Schnorr Forge](https://systemslibrarian.github.io/crypto-lab-schnorr-forge/)
- [Blind Sign](https://systemslibrarian.github.io/crypto-lab-blind-sign/)
- [Ring Sign](https://systemslibrarian.github.io/crypto-lab-ring-sign/)
- [Signature Gate](https://systemslibrarian.github.io/crypto-lab-confirmer-signatures/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You are Alice; your Python
`forge(oracle)` reads `oracle.view()`, may ask for Bob's ordinary signatures with `oracle.bob_sign`,
and returns `{"message", "signature"}`. You win when Victor accepts it as Bob's proxy signature.

- **MUO partial delegation:** recompute σ — success 1.
- **LKK:** the WBZD forged key — success 1.
- **Naive certificate:** repackage Bob's ordinary signature — success 1.
- **BPW certificate:** success 0.

Download `proxy-sign-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter,
worked solutions, shared fixtures and native tests. The worksheet is
[docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
