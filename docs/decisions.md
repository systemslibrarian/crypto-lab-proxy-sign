# Decisions made during the build (2026-12-31)

Recorded here instead of stopping to ask; each can be revisited by the owner.

1. **Pre-flight.** `systemslibrarian/crypto-lab-proxy-sign` existed as an empty repository. No card
   titled "Proxy Sign" is in the hub `CATALOG.md`; a search of `CATALOG.md` and `corpus/labs.jsonl`
   for "proxy signature", "delegation-by", "sanitizable signature" and "redactable" found no lab
   (checked 2026-12-31), so no existing lab teaches this mechanism. The brief's neighbours all exist
   and are live (HTTP 200): Schnorr Forge, Blind Sign, Ring Sign, Signature Gate
   (`crypto-lab-confirmer-signatures`) and FROST Threshold; they are the Related demos. Port 4779 was
   assigned by the owner for this build; pinning it in the catalog's port registry is the hub session's step.
2. **The group.** The 256-bit prime-order subgroup of Z_p^* from RFC 5114 section 2.3, not Ed25519.
   MUO write the scheme in Z_p^*, and the step the lab is about — a group element K used as an
   exponent, K^K — is literal there: the exponent is the integer K reduced mod q. On a curve it would
   need an invented point-to-scalar map. RFC 5114 prints test data for the group (Appendix A.3), which
   became the one published KAT. Caveat, stated in `group.ts`: RFC 8247 section 2.4 says this group
   (IKEv2 group 24) SHOULD NOT be used, because its generation cannot be verified. It is a teaching
   choice.
3. **Subgroup instead of all of Z_p^*.** MUO's section 3.1 works mod p − 1 with g generating Z_p^*.
   This lab works in the order-q subgroup with exponents mod q, the form Wang, Bao, Zhou and Deng use
   (section 2.1). Consequence recorded in kat-sources.md: MUO's U = −1 relation (section 3.2) has no
   analogue in the subgroup and is not tested.
4. **Schnorr binds the key.** The challenge is e = H("schnorr", Y, R, M) — key-prefixed, as in EdDSA.
   BPW's section 6.1 hashes M‖R only. One consequence is recorded in accuracy-findings.md: Dong, Liu
   and Chen's LKK conversion attack needs the unkeyed hash, so it is not reproduced. The brief's
   mutation D(4) (the hash omits the key) is killed by the independent KAT.
5. **Which published attack is reproduced.** The brief asked to choose between EP2003-0200 and
   EP2003-0196. Chosen: EP2003-0196 (Wang, Bao, Zhou, Deng), section 3.1, the original signer's
   forgery on the Schnorr-based LKK scheme. It is exactly the brief's fact 3 ("signing a warrant into
   a key the original can still derive does NOT fix the MUO problem"), it reproduces on this lab's
   Schnorr unchanged, and it frames the proxy rather than only converting one of his signatures.
6. **The LKK scheme is taken from its reviewers.** The LKK paper (SCIS 2001) is not in the library.
   Its equations come from WBZD section 3.1 and Dong–Liu–Chen section 2.2, which agree. The warrant
   signature keeps LKK's own hash h(mw, rA) (no key), as printed.
7. **Delegation by certificate.** BPW Construction 4.1 exactly (tags 11, 00, 01, each one byte; the
   proxy signs pk_i with M), plus two additions, both stated on the page:
   - a **directory check**: the verifier requires pk to be a key registered to the named proxy.
     Without it the original signer can write a certificate naming the proxy with her own key (see
     accuracy-findings.md). The directory holds several keys per name (Bob has an old laptop key), so
     the certificate's binding of one key still matters — that is what the `old-key` edge case and
     mutation M03 test;
   - a **validity window** in ω (notBefore, notAfter), checked against the verifier's date, so that
     the brief's "certificate expired" edge case exists. BPW's ω is a message space only.
8. **The naive scheme** is BPW's "naive implementation" (no tags; the proxy signs M only), isolated
   behind a select, never the default, marked broken on the page.
9. **Sanitizable and redactable signatures (roadmap extra).** Computed: Ateniese, Chou, de Medeiros
   and Tsudik's sanitizable signature (section 4.2), over the same group and the same Schnorr
   signature, with the key-exposure-free AdM chameleon hash the paper requires (section 4.3, from
   Ateniese–de Medeiros SCN 2004 section 4). It fits the story as a second kind of delegation: not the
   power to sign new messages, but the power to change designated blocks of one signed message — and
   it answers the same two questions the proxy exhibits ask: who may change what, and what the
   verifier can tell afterwards (it sees which blocks were mutable, not whether they changed). The
   judge step computes accountability; a last panel computes why Krawczyk–Rabin's hash would hand the
   signer the sanitizer's trapdoor (ACdMT section 4.3). **Not computed:** redactable signatures
   (Johnson–Molnar–Song–Wagner; Steinfeld–Bull–Zheng content extraction). They are described on the
   page and in Further reading. Scoping reason: one computed construction, fully tested, was what the
   owner asked for; a second would have needed its own KATs, claims and mutations for a variant whose
   lesson (anyone may delete) the page can state in a sentence. ACdMT use a document ID and a block
   index in each hash input; this lab adds a one-byte type tag before each block in the signed payload
   so a fixed block cannot be read as a hash value. ACdMT write p = uq + 1; AdM write a safe prime.
   RFC 5114's p is of the first form.
10. **Exhibit order.** The brief's six exhibits in its order, then Sanitizable (07) and the Challenge
    (08). The LKK forgery sits in exhibit 04 (The flaw) beside the MUO fixture, and the certificate
    attempt is shown there too, as the brief's negative-claim fixture asks ("exhibit 5 beside it").
11. **Challenge.** Kind Forge, level Advanced, Tier A (the win condition is a forgery accepted by the
    real verifier). Four exercises — muo, lkk, cert-naive, cert — with exact best success 1, 1, 1, 0.
    The oracle's helpers (`sign`, `proxy_sign`, `certify`, `warrant_hash`) are pure functions Alice
    could compute herself from the documented encodings; they keep the student's Python about which
    keys exist and what gets signed. MUO attribution: a win needs the K Alice issued to Bob (MUO's
    identifiability: the original identifies the proxy by K).
12. **Accent.** `#f8f081`, the brief's. Checked in CIELAB against the 169 hex accents found in the hub
    corpus plus the eleven accents of labs built today: nearest `#d5e495` (ΔE 18.9, built today),
    `#b8c34a` (MAYO Seal, 19.5), `#f3ca72` (Hash Hunt, 19.6), `#f5ea47` (built today, 21.8). No
    collision, so it was kept. Contrast: 15.7:1 against the top bar, 16.0:1 on the page; ink `#2b2700`
    on it 12.8:1. Light audit palette `#7a6b00`: 3.5:1 against the bar, white text on it 5.3:1.
13. **Size budget.** The deferred Challenge chunk is 8.9 KiB gzip (the game, three Python programs and
    ten-paper reading data); its budget is 10 KiB, as in Key Evolve, Byzantine Broadcast and Vault
    Recovery. Every other budget is the reference lab's.
14. **Accuracy pass and citations.** Sections cited for BPW are from the ePrint version (2003/096),
    which is the copy in the library; the journal version's numbering was not checked. Krawczyk–Rabin
    is cited by its ePrint report number from the catalog ID; the link was not fetched (no contact
    with IACR).
15. **Not done here:** the GitHub "About" line (the proxy refuses repository-settings writes) and the
    catalog card and port registration (the hub session's steps).
16. **Outside review, 2027-01-01** (recorded in full in `docs/review-2027-01-01.md`). Revocation stayed
    out of scope and was said so on the page (superseded the same day by item 17: revocation is built). No revocation list or trusted timestamp was added (the
    review asked for no new protocols). The expired case instead shows the same signature passing as of
    the day Bob signed and failing as of Victor's date. The RFC 8247 warning from item 2 and the
    key-prefixed hash from item 4 now appear on the page as lab adaptations.
17. **Revocation, built (follow-up of 2027-01-01, review P1).** The owner asked for the real thing in
    place of "out of scope". What was added, all in exhibit 05 and in lab-local code
    (`src/proxy/revocation.ts`, `src/parties/tsa.ts`):
    - *Record.* Alice signs `0x02 ‖ lp(certificate id) ‖ u32(revokedOn)` with her own Schnorr key. The
      tag is the two-bit value 10, the one Construction 4.1's tags (11, 00, 01) leave free, so a record
      can never be read as a certificate, a proxy signature or a standard signature. The certificate id
      is SHA-256 of the certificate's tagged payload, R and s, standing in for the serial number an
      X.509 CRL lists (RFC 5280 §3.3). A record revokes from its date on, inclusive.
    - *Trust.* The directory publishes records as posted. Victor counts one only if it verifies under
      the key the certificate verifies under (Alice's) and names this certificate. As RFC 5280 §3.3
      says of CRLs, a signed list can travel over untrusted servers; so a forged record is refused by
      its signature, not by the directory.
    - *Dated proxy signature.* BPW's proxy signature carries no date. Here, in the revocation section
      only, Bob signs `0x01 ‖ lp(pk_i) ‖ lp(M) ‖ u32(claimedOn)`. The undated encoding of the rest of the
      exhibit is unchanged, so every earlier KAT, claim and Challenge game stands.
    - *Two questions.* `lifecycle()` runs the same checks twice: as of the signing date (question 1) and
      as of Victor's date (question 2). Victor's date is 2027-01-25, inside the window, so a "now"
      refusal is revocation and never expiry.
    - *Negative claim.* Without a time-stamp, question 1 takes the date from the signature, which only
      Bob vouches for; a revoked Bob backdates and passes. Scoped to this verifier, stated on the page,
      fixture "backdated".
    - *Time-stamp (optional, kept small).* A time-stamp authority signs `lp("time-stamp") ‖
      lp(SHA-256(dated payload ‖ R ‖ s)) ‖ u32(time)` with its own key, held in the directory; with one
      required, question 1 is asked about its date (RFC 3161 §1: showing a signature was applied before
      its certificate was revoked). Links to the Timestamp Chain lab, checked live.
    - *Not built.* CRL issue periods and late distribution (Victor sees every record posted by his
      date), OCSP (RFC 6960; not needed for the terms used, not cited), a compromised time-stamp key,
      and revocation for the MUO and LKK schemes (their flaw is elsewhere).
    Sources read at the RFC Editor on 2027-01-01: RFC 5280 §3.3, §5.1.2.6, §5.3.2; RFC 3161 §1. Both
    DOIs checked in OpenAlex and Crossref (`docs/doi-verification.json`). Size: initial JS 24.59 kB of
    35 kB gzip; the Challenge chunk, which carries the reading data (now twelve entries), is 9.33 kB of its
    10 KiB budget.

