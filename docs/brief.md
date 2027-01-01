# Build brief — crypto-lab-proxy-sign

Written 23 November 2026; revised the same day after an external review (corrections are built into the text). Paste this whole file to the coding agent, or save it as `brief.md` in the new
repo. It is self-contained apart from `_MASTER-TEMPLATE.md`, which must be in the repo root (or
readable at `audits/_MASTER-TEMPLATE.md` in the crypto-lab catalog repo).

> **STATUS: PIN FIRST — your first task is to transcribe the source items below and report them; do not write lab code until they are pinned.**
> - Transcribe the MUO partial-delegation equations from CL10407 (including how K, a group element, becomes a scalar exponent) and the delegation-by-certificate scheme and security notions from EP2003-0096 (BPW), with section references, before coding.
> - Renamed from "Signature Zoo" in the review.

**Where this lab came from.** The owner's Master Catalog (Google Sheet "00 - Master Catalog - All
Crypto Papers") was matched against all 264 Crypto Lab labs on 23 November 2026. 169 papers in the
owner's library matched no existing lab well and were grouped automatically under
"Proposed: Signature Zoo" (see the catalog's **Proposed New Labs** tab and the packet file
"CL packets - Proposed new labs"). That grouping is loose. Build from the canonical sources below,
not from the whole group.

**Using the owner's papers.** The sources below are in the Master Catalog with Paper IDs, DOIs and
Google Drive links; your session has Drive access — read them there to fill gaps and to confirm
every fact this brief tells you to confirm. Some copies are paywalled or institution-licensed:
use what you learn from them, cite them by title and DOI, quote at most a sentence where exact
wording matters, and never copy text, figures, tables or the PDFs themselves into the repo or the
README. Figures and tables from the papers may be recreated from the underlying concepts and the
lab's own computed data, in the lab's own design. Do not trace or replicate a paper's figure
layout, labels, or styling. Sources marked "not in the library" must be obtained from the
publisher; if you cannot reach one, say so in your report and do not reconstruct its content from
memory.

---

## KICKOFF (read this first)

Build a new Crypto Lab browser demo (Vite + TypeScript, static site, no backend) in the
repository **`crypto-lab-proxy-sign`**.

Read `_MASTER-TEMPLATE.md` in full and treat it as the BINDING spec for build, teaching, look,
accessibility, README and deploy. If `audits/kickoff.md` has been given to you, it governs how you
work inside this repo. This brief supplies only the demo-specific facts and the acceptance checks.
Where the template and this brief disagree on build/teach/look/a11y, the template wins. Where this
brief states cryptographic facts, check them against the cited primary source and by computation;
if you find one wrong, do not silently deviate: write "Brief said X; that is wrong because Y
(source or computation)" in your report and build the correct thing.

Build to every standard in the template, in its order: §1 Build, §3 Look, §2 Teach,
§4 Accessibility (including §4.1a setup rules, §4.1b claims suite, §4.1c mutation discipline run
from a script, §4.1d negative claim, §4.1e zero-test guard), §5 README, §6 Deploy with §6.1 and §6.2.

Hard rules (from the template; repeated because they are the ones that get broken): real
computation only, never a canned or simulated verdict; honest scoping in the page and the README;
do NOT weaken a gate to get a green run; if something cannot pass honestly, leave it failing and
say so. Do not touch the shared catalog files. Copy the top bar from an existing lab. Copy the
accessibility gate and `claims.spec.ts` shape from `crypto-lab-schnorr-forge` and rewrite every
lab-specific passage. Tests are written from the expected outcomes in this brief and the cited
sources, never from your own implementation's output; a mutation must break the mechanism behind a
verdict, not the flag that displays it.

When done, report: one-line summary with the test count; the mutation ledger (each mutation,
killed or not); every "confirm" item below with what the source actually says; confirmation that
grouping / auto-merge / PR gate / workflow_dispatch are all present; and the card metadata listed
at the end of this brief.

---

## BATCH-WIDE REQUIREMENTS (apply to every lab in this batch)

1. **Claim-to-evidence table** in the README and in a `claims.md`: claim | execution mode (computed / simulated model / text only) | evidence (test name) | source (section/page) | interpretation limit.
2. **Split the tests:** deterministic correctness; source KATs; property tests; statistical demonstrations. Only the first three gate CI. Statistical results are displayed with N and a 95% confidence interval and never used as flaky pass/fail cut-offs.
3. **Randomness:** the UI uses `crypto.getRandomValues`; tests inject a deterministic seeded RNG through an interface. Test seeding must never leak into the shipped default (a test asserts the default RNG is the cryptographic one).
4. **Exact encodings:** state the byte encoding of every hash/HMAC input, transcript, group element, integer and domain-separation label, in the code comments and the README.
5. **Independent oracle:** every "brief author's computation" is reproduced by a concrete independent route — a published vector, a second algorithm, an algebraic invariant, or a separately written reference in the test — and is never the only oracle.
6. **Boundaries:** subgroup/on-curve checks, canonical encodings, strict parsing and domain-separated transcript hashes wherever group elements, signatures or ciphertexts cross a module boundary.
7. **Threat-model line on every attack exhibit:** attacker inputs, oracle access, trusted components, success event, and what the exhibit does not establish.
8. **Units:** report trials, queries, samples and operations as separate, named quantities.
9. **No stochastic ordering assertions** ("A must be lower than B") unless a theorem guarantees them; use fixed fixtures or estimates with uncertainty.
10. **Wording:** never "secure" from a browser trial. Use "passed this check", "observed in this experiment", or "no distinguisher found within this budget". A timeout is "not completed within the budget".
11. **Figures:** may be recreated from the papers' concepts and the lab's own computed data, in the lab's own design; never trace a paper's layout, labels or styling.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-proxy-sign
- Short name (H1):   Proxy Sign
- Subtitle:          Proxy signatures · MUO partial delegation · delegation by certificate
- One-liner:         Browser-based proxy signatures — Mambo–Usuda–Okamoto partial delegation and delegation by certificate built on real Schnorr signatures side by side, with the original signer, the proxy and the verifier as separate parties, and the original signer forging "proxy" signatures under partial delegation while the certificate scheme forces the proxy's own key
- Concept to teach:  Delegating signing power is easy to get wrong. In partial delegation the original signer computes the proxy key, so a "proxy" signature cannot show who made it. A secure scheme needs the proxy's own secret key in every proxy signature.
- Primitives/spec:   M. Mambo, K. Usuda, E. Okamoto, "Proxy signatures for delegating signing operation", ACM CCS 1996 (library CL10407). A. Boldyreva, A. Palacio, B. Warinschi, "Secure Proxy Signature Schemes for Delegation of Signing Rights", J. Cryptology 2012 (EP2003-0096). Published attacks in the library: EP2003-0200, EP2003-0196 — read and choose the one reproducible on Schnorr; state which.
- Accent (--accent): #f8f081   (assigned centrally for this batch of 25 to differ from every accent recorded in the crypto-lab corpus on 23 November 2026; confirm against the live catalog and neighbouring cards)
- Favicon emoji:     🦓
- In scope:          see SCOPE below
- Non-goals:         see SCOPE below

GitHub "About" line: use the one-liner above.

---

## PRE-FLIGHT (verify, do not assume)

1. Confirm the repository name is free under `systemslibrarian` and no catalog card is titled
   "Proxy Sign".
2. In the catalog repo, search `CATALOG.md`, `corpus/labs.jsonl` and the lab READMEs for
   `proxy signature`, `delegation`, `warrant`. If an existing lab already teaches this lab's core
   mechanism, STOP and report which lab and which panel — do not build a duplicate.
3. Labs the brief author expects to be neighbours (link the ones that exist under Related Demos,
   and do not re-teach what they already teach):
   - Schnorr Forge (`crypto-lab-schnorr-forge`)
   - Blind Sign (`crypto-lab-blind-sign`)
   - Ring Sign (`crypto-lab-ring-sign`)
   - Signature Gate (`crypto-lab-confirmer-signatures`)
   - FROST Threshold (`crypto-lab-frost-threshold`)
4. Playwright port: ask the catalog tool (`node tools/port-sync.js` in the catalog repo). If you
   cannot reach the catalog repo, stop and ask the owner for a port. Never 4173.

---

## SOURCES AND WHAT EACH IS FOR

In the owner's Master Catalog (rows marked "intake (new)" were supplied on 23 November 2026 and sit in the Drive folder "04 - Upload New Papers Here" until catalogued):

| Paper ID | Title | Year | Venue | DOI | Copy |
|---|---|---|---|---|---|
| CL10407 | Proxy signatures for delegating signing operation | 1996 | Proceedings of the 3rd ACM conference on Computer and communications security  - CCS '96 | 10.1145/238168.238185 | [Drive](https://drive.google.com/file/d/1M12D8OtD5YNSXPOBPRSIMbqEBRAHKpRE/view) |
| EP2003-0096 | Secure Proxy Signature Schemes for Delegation of Signing Rights | 2003 | Journal of Cryptology | 10.1007/s00145-010-9082-x | [Drive](https://drive.google.com/file/d/1l04Ph83twkm0dmq7tCjfOKQZ9iu1MoKl/view?usp=drivesdk) |
| EP2003-0200 | Cryptanalysis of B.Lee-S.Kim-K.Kim Proxy Signature | 2003 | — | — | [Drive](https://drive.google.com/file/d/1cid_pPOV_aD2jAZxFQGVW9IHeTdUL76S/view?usp=drivesdk) |
| EP2003-0196 | Security Analysis of Some Proxy Signatures | 2003 | Information Security and Cryptology - ICISC 2003 | 10.1007/978-3-540-24691-6_23 | [Drive](https://drive.google.com/file/d/1s_F4tB_hgOjBzj4LYrovd6A_UA5kHntR/view?usp=drivesdk) |

Not in the library (obtain from the publisher; cite by title, authors, venue, year):
- none named

---

## FACTS (write tests from these, not from your code)

1. **Schnorr** in a prime-order group (Ed25519 via a vetted library, or a prime-order subgroup of Z_p^*; justify per §0). Every group element that is used as an exponent goes through a defined encoding-to-scalar map, stated on the page.
2. **MUO partial delegation** (transcribe exact equations from CL10407): the original signer (x, y = g^x) picks k, K = g^k and computes σ = x + k·enc(K) mod q; the proxy key is σ with public key y' = y·K^{enc(K)}. Because the original chose k, the original can compute σ too — so it can produce proxy signatures.
3. **Delegation by certificate** (BPW, EP2003-0096): the original signs a certificate binding the proxy's own public key, the message space and validity; the proxy signs with its own secret key; verification checks the certificate and the proxy signature, with domain-separated context. The original cannot produce a proxy signature without the proxy's secret key. Signing a warrant into a key the original can still derive does NOT fix the MUO problem.
4. **Properties** (BPW definitions) for the property table; each cell tied to an exhibit or a stated game.

---

## SCOPE

In scope, as exhibits in this order:

1. **Why delegate.** Plain intro.
2. **Plain Schnorr.** Keygen, sign, verify (link Schnorr Forge).
3. **MUO partial delegation.** Three parties; proxy key derived; proxy signature verified.
4. **The flaw.** The original signer, knowing x and k, computes σ and makes a signature that verifies as a proxy signature — attribution impossible.
5. **Delegation by certificate.** Same experiment; the original's attempt fails because it lacks the proxy's secret key.
6. **Property table** per BPW, each cell tied to an exhibit or game.

Non-goals (say so on the page and in the README): threshold/proxy-blind/proxy-ring variants, pairing-based schemes.

---

## SECURITY / CORRECTNESS INVARIANTS

1. All signatures are real and verified by the same verifier code.
2. Party keys live in separate modules; tests ensure the proxy never sees x and the original never sees the proxy's secret key in certificate mode.
3. The flaw demonstration uses the published scheme exactly; deviations are documented.

If an invariant conflicts with a feature, the invariant wins.

---

## ARCHITECTURE

`group/schnorr.ts`, `proxy/muo.ts`, `proxy/cert.ts`, `parties/*.ts`. Pure modules with no DOM under `src/`, UI under `src/ui/`, long runs in a cancellable
worker with a time budget ("not finished within the budget" is never reported as a result).

---

## UI AND VISUAL SEMANTICS

Follow §3. Three party columns; message flow as an ordered list; attribution verdict with icon + text. State is never carried by colour alone (icon + text + colour); layout stacks
below 640px; plain-language "what is this / why it matters" intro before any number or hex.

---

## EDGE CASES (each fails closed and teaches via its message)

- Certificate expired: verify fails with reason.
- Message outside the certificate's message space: fails.
- Malformed σ (≥ q): rejected.

---

## EXTENSION SEAMS (shape now, do not build)

Threshold proxy. Mark each with `// [extension] point` and name it on the page as "not built here".

---

## ACCEPTANCE CHECKS — expected outcomes, derived independently of any implementation

Values marked "brief author's computation" were computed in Python from the definitions stated
here; reproduce them with your own code. Any value labelled "confirm" must be checked against the
named source before it becomes a test.

**A.** After transcribing CL10407: g^σ equals the proxy public key as the paper defines it, for 100 seeded delegations.
**B.** Proxy signatures verify under the proxy public key/verification rule; fail under y alone.
**C. Attribution flaw:** in MUO mode, the original signer (knowing x, k) produces a signature that verifies as a proxy signature — this test MUST pass. In certificate mode, the original signer with every key it legitimately holds cannot produce a verifying proxy signature on a fresh message — this test MUST also pass (its attempt is rejected).
**D. Mutations:** (1) σ = x + k mod q (K dropped); (2) verifier skips the certificate check; (3) certificate omits the proxy public key; (4) challenge hash omits the public key; (5) certificate mode lets the proxy sign with a key derived from the original's secret (killed by test C).
**E. Fail-closed named tests:** each EDGE CASE; invariant 2.

---

## NEGATIVE CLAIM (§4.1d)

Claim, scoped to the construction on the page: **"Every signature here verifies. In partial delegation that is the problem: a valid proxy signature cannot tell you whether the proxy or the original signer made it."**

Evidence fixture: Exhibit 4: the original-signer-made signature verifies as a proxy signature (green), verdict `VALID — AND UNATTRIBUTABLE`; exhibit 5 beside it shows the same attempt rejected under the certificate scheme.

The three §4.1d assertions go in `e2e/claims.spec.ts`. Bite tests: delete the negative-claim text
and assertion 3 must fail; break a check inside the fixture and assertion 2 must fail.

---

## README NOTES

Follow §5. "What It Is" names the exact primitives, the security model, what is real vs modelled,
and "not production software — a teaching demo". "When to Use It" includes at least one "do NOT".
"What Can Go Wrong" is the concept line. "Real-World Usage": only what a cited primary source
states, with dates. "Build & Verify": test count, the KATs above, the mutation ledger summary, and
the a11y gate. Credit papers by title, authors and DOI, linking publisher pages, never PDF copies.
Cite MUO and BPW; state that the "Zoo" name was dropped because the lab implements one family.

---

## CARD METADATA TO REPORT BACK (for the catalog session; do not edit the catalog yourself)

Title: Proxy Sign. Subtitle as above. Suggested category: SIGNATURES. Suggested level:
advanced. Chips: only what the source actually implements. Accent #f8f081. After the
lab is live, the catalog session should rerun the Master Catalog lab match so the "Proposed:
Signature Zoo" papers move to this lab.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
