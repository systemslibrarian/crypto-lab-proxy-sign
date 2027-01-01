# Accuracy findings (2026-12-31)

Claims checked against the sources read for this lab (owner's Drive copies). Dispositions: **fixed**
(wording changed in this build), **no change** (checked and correct), **blocked** (needs the owner),
**observation** (recorded, nothing to change in the lab).

| # | Claim or passage | Source checked | Finding | Disposition |
|---|---|---|---|---|
| 1 | Brief fact 2: σ = x + k·enc(K) mod q, y′ = y·K^enc(K) | MUO CCS 1996 §3.1 | The paper has σ = s + kK mod p−1 in Z_p^* with g a generator of Z_p^*. The brief's form (subgroup, mod q) is WBZD §2.1's. Both are stated on the page. | no change (documented, decisions 3) |
| 2 | "The original can produce proxy signatures" | MUO §2, condition (i) | The paper's own unforgeability condition begins "besides an original signer" — the flaw is acknowledged by design (proxy-unprotected). The page quotes this. | no change |
| 3 | Brief fact 3: delegation by certificate; "the original cannot produce a proxy signature without the proxy's secret key" | BPW ePrint §4, Construction 4.1 | As printed, PV reads pk from the proxy signature and ID returns j; nothing in PV ties j to a registered key. Read literally, the original can certify (j, her own pk, ω) and sign, and PV = 1 with ID = j. BPW's setting is "PKI-like" (users identified with their public keys), so the intended reading is that pk is j's registered key. The lab makes that lookup explicit. Not checked against the journal version. | observation; lab adds the directory check (decisions 7) |
| 4 | Brief: "EP2003-0200, EP2003-0196 — choose the one reproducible on Schnorr" | Dong–Liu–Chen §3; WBZD §3.1 | Both attack Schnorr-based LKK. DLC convert a proxy signature into the proxy's standard signature using sA; that needs the challenge to be H(M, r) without the key. With this lab's key-prefixed challenge the converted value is not a valid signature. The library copy's text also reads s0 = xA·H(M, rP) where the derivation needs sA·H(M, rP) (a typesetting or text-extraction slip; the derivation that follows uses sA). WBZD §3.1 reproduces exactly and is the one chosen. | observation (decisions 5) |
| 5 | Brief acceptance check D(3): "certificate omits the proxy public key" must be killed | BPW §4 | With a one-key-per-name directory the directory check alone would also stop a third party, and D(3) would survive. The lab's directory holds several keys per name, and the `old-key` case (a thief with Bob's registered but uncertified key) kills it — which is the real reason a certificate binds a key. | no change (test added) |
| 6 | Sanitizable: "weak transparency only" | ACdMT §3 | Correct: "Our construction only provides for weak transparency." The page says the verifier sees which blocks were mutable. | no change |
| 7 | Sanitizable: accountability by a judge | ACdMT §4.2 | Correct as stated: the signer shows the original block; a collision implies the sanitizer. | no change |
| 8 | AdM hash formula | ACdMT §4.3 vs Ateniese–de Medeiros §4 | Identical: r − (y^e·g^s mod p) mod q, e = H(m, r); collision r′ = C + (g^k′ mod p) mod q, s′ = k′ − e′x. ACdMT say p = uq + 1, AdM a safe prime; the lab's RFC 5114 p is the former. | no change |
| 9 | KR key exposure | ACdMT §4.3 | Correct: x = (m′ − m)/(r − r′). Computed on the page. | no change |
| 10 | JMSW redactable signatures: "anyone" may redact, tree of hashes | JMSW §4 | Correct: "given a signature Sig(x), anyone can compute a signature Sig(w) on any redaction w"; construction from GGM and Merkle trees. | no change |
| 11 | SBZ content extraction: commitments to each part signed together | SBZ §4.1.1 (CommitVector) | Correct: "one commits to the submessages and signs the concatenation of the commitments". | no change |
| 12 | Schnorr works in any group with hard discrete logarithms | Schnorr 1991 §2 ("More general groups") | Correct; the note cites section 2. | fixed during build (first draft said section 3) |
| 13 | RFC 5114 §2.3 values | RFC 5114 text | p, g, q and A.3 test data parsed from the RFC; q | p − 1, g^q = 1 and the A.3 relations hold (unit test). | no change |
| 14 | BPW citation year | Crossref | Crossref dates the online version 2010-10-16; volume 25 issue 1 is 2012, as cited. | no change |

No proposed change touches cryptographic logic, pinned vectors or tested headline claims, so nothing
is blocked for the owner.
