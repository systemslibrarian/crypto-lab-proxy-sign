# Claims and their evidence — Proxy Sign

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.
Test names are quoted from the suites: unit (Vitest), Python (`python/tests/test_kit.py`), claims
(`e2e/claims.spec.ts`, `e2e/student-challenge.claims.spec.ts`).

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| The group is RFC 5114 §2.3: q divides p − 1, g has order q; the A.3 key pairs and shared secret reproduce | computed | unit `RFC 5114 A.3 KAT…`, `the parameters…`; Python `test_group_is_rfc5114_section_2_3` | RFC 5114 §2.3, App. A.3 | RFC 8247 says this group SHOULD NOT be used in IKEv2; a teaching choice |
| SHA-256 agrees with node:crypto; hash-to-scalar is the documented 512-bit reduction | computed | unit `SHA-256 matches node:crypto…`, `hash to scalar: the derived vectors…` | FIPS 180-4 | — |
| Schnorr signs and verifies; a changed message, key or R, and s ≥ q are rejected | computed | unit `KAT: the derived Schnorr vector…`, `round trip and rejections…`; claims `plain Schnorr: the signature re-verified outside the page…` | Schnorr 1991 | Key-prefixed challenge (decisions 4) |
| MUO: g^σ = y·K^K for 100 seeded delegations; proxy signatures verify under y′ and not under y | computed | unit `acceptance A…`, `acceptance B…`, `KAT: σ = x + k·(K mod q)…`; claims `partial delegation: g^σ = y·K^K…` | MUO 1996 §3.1 | Subgroup form, exponents mod q (decisions 3) |
| The proxy refuses σ ≥ q, K outside the subgroup, and (σ, K) that fail congruence (1) | computed | unit `the proxy refuses a bad delivery…` | MUO §3.1 Step 3 | — |
| The original signer makes a signature that verifies as an MUO proxy signature: VALID — AND UNATTRIBUTABLE | computed | unit `acceptance C (MUO)…`; claims `the negative claim…` | MUO §2 condition (i) | — |
| LKK (signed warrant, proxy's own key): the original forges a proxy key for Bob and the forgery verifies | computed | unit `the warrant patch (LKK)…`, `KAT: LKK warrant signature…`; claims `the warrant patch: Alice’s LKK forgery…` | WBZD 2003 §3.1 | LKK equations from its reviewers (decisions 6) |
| Certificates: the original with every key she holds cannot make a verifying proxy signature on a fresh message | computed | unit `acceptance C (certificates)…`; claims `delegation by certificate…` | BPW Construction 4.1, Theorem 4.2 | Plus a directory check BPW leave implicit (accuracy 3) |
| Certificates fail closed: expired warrant, message outside ω (⊥ and a forced signature), s ≥ q, a thief with an old registered key, a certificate not under the original's key, a signature for another original | computed | unit `fail-closed: …` (five tests), `a proxy signature is bound to its original signer…`; claims `delegation by certificate…` | BPW §4 | The validity window is the lab's addition |
| Lifecycle (review P1): registered key, currently authorised key, expiration and revocation are defined; revocation is out of scope. The expired case's signature passes every check as of the day Bob signed (2027-01-15) and fails as of Victor's date (2027-02-04) | computed | unit `review P1: the expired case is the same signature…`; claims `review P1: registered, authorised, expired and revoked…` (both signatures and the window re-checked in the test) | BPW Construction 4.1 (ω); the window is this lab's addition | No revocation list or trusted timestamp is built |
| The group and the key-prefixed Schnorr challenge are labelled lab adaptations, with RFC 8247 §2.4's SHOULD NOT beside the group and in the production note (review P2) | displayed | claims `review P2: the group and the key-prefixed Schnorr encoding…` | RFC 5114 §2.3; RFC 8247 §2.4; BPW §6.1 | — |
| Proxy and sanitizable signatures compared: new messages vs specified edits, what stays fixed, accountability (review P3) | displayed | claims `review P3: signing new messages and editing a signed document…` | BPW; ACdMT 2005 | — |
| BPW's naive scheme: a standard signature passes as a proxy signature; with tags it does not | computed | unit `BPW section 4, naive implementation…`; claims `delegation by certificate…` | BPW §4 | — |
| Invariant 2: the proxy never receives x; in certificate mode the original never receives the proxy's secret | computed | unit `the proxy never receives x…` | brief invariant 2 | Scans what each party sent |
| The property table: each of 20 cells measured by running the scheme | computed | claims `properties: every measured cell matches what the papers say…` | BPW Def. 3.2; MUO §2; WBZD §1 | A ✓ is an observation, not a proof |
| Sanitizable: the sanitizer changes a mutable block and the document verifies with the same signature value; a fixed block cannot change; the judge names the sanitizer | computed | unit `sign, sanitize a mutable block…`, `immutability…`, `accountability…`; claims `sanitizable: the changed block opens the same chameleon hash outside the page…` | ACdMT 2005 §3, §4.2–4.3; AdM 2004 §4 | Weak transparency only |
| Krawczyk–Rabin: two openings of one value give the trapdoor | computed | unit `KAT: Krawczyk–Rabin value, collision, and key exposure…`; claims `sanitizable…` | ACdMT §4.3; KR 1998 | — |
| Redactable signatures | text only | — | JMSW 2002 §4; SBZ 2001 | Described, not computed |
| Challenge: the worked program wins 1, 1, 1, 0; the control never wins; the kit rebuilds eight of the page's games with the same views, answers and verdicts | computed | unit `the worked program wins exactly as predicted…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_wins_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted — 1, 1, 1, 0…` | MUO; WBZD; BPW | — |
| The UI's randomness is crypto.getRandomValues; tests inject a seeded source | computed | unit `the shipped default source is crypto.getRandomValues`, `no UI or party module imports the seeded test generator…` | batch requirement 3 | — |

## Negative claim

> Every signature here verifies. In partial delegation that is the problem: a valid proxy signature cannot tell you whether the proxy or the original signer made it.

Fixture: exhibit 04. Alice delegates to Bob with K; Bob signs one order; Alice recomputes σ from x and
the k she chose and signs another. Victor's four checks on each signature — K in the subgroup, R in
the subgroup, s canonical, g^s = R·Y^e under y·K^K — all pass: **VALID — AND UNATTRIBUTABLE**. The
claims suite re-verifies both signatures outside the page under the same y′. Beside it, the same
attempt under delegation by certificate is rejected.

Bite tests: mutation M14 removes the statement (assertion 3 fails); M15 switches off one check in the
fixture (assertion 2 fails). See `mutations/observed.json`.
