# Secure Aggregation

**Pairwise masks · dropout recovery · double masking · thresholds**

Browser-based secure aggregation — pairwise masks, Shamir dropout recovery and double masking side by side, with real ECDH P-256 key agreement, a server that calls a slow user dropped or splits the survivors to unmask one input, and two honest rounds that pass every check and still give away one user's data

## What It Is

Federated learning trains a shared model on data that never leaves people's phones: each phone sends only an update. But an update can still say a lot about what was typed or spoken. Secure aggregation, as designed by Bonawitz et al. (2017), lets the server learn the sum of many users' updates and nothing else about any one of them — even when some users drop out halfway.

Every two users agree on a mask by Diffie–Hellman key agreement; one adds it, the other subtracts it, so the masks vanish from the sum (the idea of Chaum's dining cryptographers). Each user Shamir-shares its masking key, so the survivors can rebuild the masks of users who drop. A second, self mask — double masking — stops a server that calls a slow user dropped from reading its message.

This lab runs that protocol in the page. Key agreement is real ECDH P-256 on WebCrypto, every secret is really Shamir-shared over GF(2^521 − 1) and reconstructed, and masks come from a SHA-256 counter-mode generator in Z_{2^32}. What is simulated: the phones, the network and the server. **Not production software — a teaching demo.**

## Exhibits

1. **Masks that cancel** — five phones' emoji counts; every pair derives one seed from both sides; five messages that each look random sum to the exact totals. Edit the counts.
2. **A user drops out** — pick who drops after masking; the naive sum is garbage; the survivors' shares rebuild the dropped keys and the exact total; below the threshold the round is refused.
3. **A message that arrives late** — the server says a user dropped, collects its key, then receives its message: with pairwise masks only, the input is read; with double masking, every survivor refuses the second share.
4. **Splitting the survivors** — the server tells some users the target dropped and the rest that it survived; choose the threshold and the colluders, and run the attack in every combination.
5. **The sum is what leaks** — the negative claim: two honest rounds, every check passes, and their difference is one user's counts.
6. **Challenge** — `def forge(oracle) -> dict:` in Python: play the server and learn user 0's input.

## When to Use It

- To see why pairwise masks cancel, and why they need key agreement.
- To see how secret sharing lets a protocol survive dropouts — and what that recovery costs.
- To see what double masking and the threshold each protect against.
- **Do NOT** read secure aggregation as protecting what the sums reveal: exhibit 05.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-secure-aggregation/

## What Can Go Wrong

With pairwise masks only, a server that falsely reports a dropout reads the "dropped" user's late message. With a threshold low enough for two groups of honest users plus colluders to each reach it, a server that tells different users different stories rebuilds both of a user's secrets. And whatever the protocol, a server that chooses its cohorts can learn a single user's input from two sums.

## Real-World Usage

- Bonawitz et al.'s protocol was designed for federated learning on mobile devices; later work (Bell et al., 2020) cut its cost from linear to logarithmic in the number of users.
- Deployed federated learning pairs secure aggregation with differential-privacy noise, as in Kairouz, Liu and Steinke (2021), precisely because the sum itself can leak.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-secure-aggregation/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 23 tests in 5 files** — SHA-256 against node:crypto; the PRG block by block and the opposite masks of a pair; Shamir reconstruction at every threshold from 2 to 7; ECDH P-256 agreeing on both sides, with node:crypto, and from a key rebuilt out of its shares; masks that cancel; dropouts recovered and refused below the threshold; the late message with single and double masking; the split attack at every threshold and number of colluders; the negative claim; the Challenge game, its fail-closed paths and its shared fixtures; the reading list.
- **Native Python kit: 14 tests** — the same game, the PRG against the page's vectors, eight of the page's real rounds replayed through the kit's programs, the worked program and control, an oracle that offers `run` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command. Passes on Python 3.14.
- **Claims suite (Playwright): 20 tests** — five displayed-claim tests that re-derive the page from the evidence each exhibit publishes (every mask re-expanded with a PRG written in the test and every masked input re-added mod 2^32, every public key checked on P-256, the dropout totals, the late user's rebuilt key checked against its advertised public key and its masks recomputed with node:crypto ECDH, the split grid against the share-counting rule, and the negative-claim fixture), the reading section, and the Challenge's identity, exact runs, fail-closed paths, lifecycle, sharing and accessibility states.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 27 of 27 killed** — 15 in `scripts/mutate.mjs` (masks that do not cancel, a stuck PRG counter, a skipped pair, wrong Lagrange signs, a round below the threshold, both kinds of share revealed, no self mask, dropped masks removed with the wrong sign, a truncated ECDH secret, colluders giving one kind, a second round that includes the target, a wrong total shown, both §4.1d bites and an accessibility bite) and 12 in `mutations/check-student-challenge.mjs` (inverted scorer, an extra round, the self mask off, the cohort never fixed, late messages withheld, self masks shown for dropouts, too many and duplicate dropouts, sticky failure, any answer, an answer before a round, the random source). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> Secure aggregation hides each input inside the sum; it does not hide what the sum itself reveals. A server that aggregates two cohorts differing by one user learns that user's input from the difference, and every check of the protocol passes.

Evidence fixture (exhibit 05): round 1 aggregates all eight phones and round 2 every phone but Ada's, each with double masking and threshold 5; in both, every self mask is rebuilt from at least 5 shares, no user reveals a masking-key share, and the server learns exactly the cohort's totals — **EVERY CHECK PASSED — AND THE SERVER HAS ADA'S EXACT COUNTS**.

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md). The DOI checks are in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Everything runs on the main thread. A round of eight users is 8 key generations, 28 key agreements and 112 Shamir shares — a few tens of milliseconds. The split-attack grid runs 15 rounds and takes a second or two.

## Non-goals

The consistency round and signatures of the actively secure protocol, authenticated encryption of the shares, quantization of real-valued model updates, differential-privacy noise, sparse communication graphs, and real networks.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The signature underneath.** C. P. Schnorr, “Efficient Signature Generation by Smart Cards,” Journal of Cryptology 4(3), 1991, pp. 161–174. [doi:10.1007/BF00196725](https://doi.org/10.1007/BF00196725). Plain Schnorr: The signature every scheme here is built on: commit to g^r, hash the commitment with the message, answer with r + e·x mod q. Section 2 also notes it works in any group where discrete logarithms are hard.
- **The group.** M. Lepinski and S. Kent, “Additional Diffie-Hellman Groups for Use with IETF Standards,” RFC 5114, January 2008. [doi:10.17487/RFC5114](https://doi.org/10.17487/RFC5114). Plain Schnorr: The group: section 2.3 gives the 2048-bit prime p, the 256-bit prime q dividing p − 1 and a generator of order q; Appendix A.3 gives the key pairs and shared secret the unit tests reproduce.
- **Proxy signatures.** Masahiro Mambo, Keisuke Usuda and Eiji Okamoto, “Proxy Signatures for Delegating Signing Operation,” ACM CCS 1996, pp. 48–57. [doi:10.1145/238168.238185](https://doi.org/10.1145/238168.238185). Partial delegation: Section 3.1, the Basic Protocol: σ = s + k·K from the original’s secret s, checked by the proxy with congruence (1), g^σ = v·K^K, and verified under v′ = v·K^K. Section 2 classifies full delegation, partial delegation and delegation by warrant. The flaw: Section 2, condition (i): besides the original signer, only the designated proxy can create a proxy signature — the paper itself leaves the original able to sign as the proxy. The properties: Section 2 lists the original conditions: unforgeability, verifiability, distinguishability, identifiability and undeniability. Challenge: The first exercise: the original signer recomputes the proxy key it issued.
- **The warrant patch, broken.** Guilin Wang, Feng Bao, Jianying Zhou and Robert H. Deng, “Security Analysis of Some Proxy Signatures,” ICISC 2003, LNCS 2971, 2004, pp. 305–319. [doi:10.1007/978-3-540-24691-6_23](https://doi.org/10.1007/978-3-540-24691-6_23). The flaw: Section 3.1 reviews the Schnorr-based Lee–Kim–Kim scheme, with a signed warrant and the proxy’s own key, and gives the original signer’s forgery this exhibit runs: rA = yB^-1·g^c. The properties: Section 1 restates them as requirements R1 to R5, strong unforgeability and prevention of misuse included, and shows four schemes of the time miss them. Challenge: The second exercise: the original signer cancels the proxy’s own key in the verification key with a chosen commitment.
- **Delegation by certificate, done right.** Alexandra Boldyreva, Adriana Palacio and Bogdan Warinschi, “Secure Proxy Signature Schemes for Delegation of Signing Rights,” Journal of Cryptology 25(1), 2012, pp. 57–115 (sections cited from the ePrint version 2003/096). [doi:10.1007/s00145-010-9082-x](https://doi.org/10.1007/s00145-010-9082-x). Delegation by certificate: Section 4, Construction 4.1: delegation by certificate with the tags 11, 00 and 01 and the designator’s key inside the proxy signature, and the naive version’s two attacks this exhibit shows broken. Theorem 4.2: secure whenever the underlying signature is. The properties: Section 3.2, Definition 3.2: the security notion the table’s rows are measured against — a proxy signature on behalf of an original signer who never designated that proxy for that message is a forgery. Challenge: The last two exercises: the naive certificate scheme, where an ordinary signature passes as a proxy signature, and the tagged construction of their section 4, where it does not.
- **Sanitizable signatures.** Giuseppe Ateniese, Daniel H. Chou, Breno de Medeiros and Gene Tsudik, “Sanitizable Signatures,” ESORICS 2005, LNCS 3679, pp. 159–177. [doi:10.1007/11555827_10](https://doi.org/10.1007/11555827_10). Sanitizable signatures: Section 3 defines immutability, privacy, accountability and weak and strong transparency; section 4.2 is the construction this exhibit runs, a chameleon hash on each mutable block; section 4.3 explains why the Krawczyk–Rabin hash exposes the sanitizer’s key.
- **A chameleon hash that keeps its key.** Giuseppe Ateniese and Breno de Medeiros, “On the Key Exposure Problem in Chameleon Hashes,” SCN 2004, LNCS 3352, 2005, pp. 165–179. [doi:10.1007/978-3-540-30598-9_12](https://doi.org/10.1007/978-3-540-30598-9_12). Sanitizable signatures: Section 4: the twin Nyberg–Rueppel chameleon hash this exhibit uses, r − (y^e·g^s mod p) mod q, and its collision algorithm, which never reveals the trapdoor.
- **Chameleon hashes.** Hugo Krawczyk and Tal Rabin, “Chameleon Hashing and Signatures,” Cryptology ePrint Archive, Report 1998/010. [eprint.iacr.org/1998/010](https://eprint.iacr.org/1998/010). Sanitizable signatures: Chameleon hashing introduced: g^m·y^r, whose trapdoor holder finds collisions — and whose collisions give away the trapdoor, as the last panel of this exhibit computes.
- **Redactable signatures.** Robert Johnson, David Molnar, Dawn Song and David Wagner, “Homomorphic Signature Schemes,” CT-RSA 2002, LNCS 2271, pp. 244–262. [doi:10.1007/3-540-45760-7_17](https://doi.org/10.1007/3-540-45760-7_17). Sanitizable signatures: Redactable signatures, described here but not computed: anyone may delete parts of a signed message and still present a valid signature, with a construction from a tree of hashes.
- **Content extraction.** Ron Steinfeld, Laurence Bull and Yuliang Zheng, “Content Extraction Signatures,” ICISC 2001, LNCS 2288, 2002, pp. 285–304. [doi:10.1007/3-540-45861-1_22](https://doi.org/10.1007/3-540-45861-1_22). Sanitizable signatures: Content extraction signatures, described here but not computed: the owner of a signed document reveals only chosen parts to a verifier, with commitments to each part signed together.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Schnorr Forge](https://systemslibrarian.github.io/crypto-lab-crypto-lab-schnorr-forge/)
- [Blind Sign](https://systemslibrarian.github.io/crypto-lab-crypto-lab-blind-sign/)
- [Ring Sign](https://systemslibrarian.github.io/crypto-lab-crypto-lab-ring-sign/)
- [Signature Gate](https://systemslibrarian.github.io/crypto-lab-crypto-lab-confirmer-signatures/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-crypto-lab-frost-threshold/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You are the server; your Python `forge(oracle)` calls `oracle.run(dropped)` once per round the exercise allows and returns `{"x0": int}`. You win when it is user 0's input.

- **Pairwise masks only, one round:** claim user 0 dropped and unmask its late message — success 1.
- **Double masking, one round:** the self mask stays hidden — success 0.
- **Double masking, two rounds:** the difference of two sums — success 1.
- **Double masking, two rounds over one cohort:** success 0.

Download `secure-aggregation-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
