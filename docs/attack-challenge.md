# Proxy Sign — Challenge worksheet (instructor and student)

You are **Alice, the original signer**. You delegated your signing authority to Bob. Your goal in
each exercise: make Victor's real verifier accept a proxy signature **by Bob** on a purchase order
Bob never signed. You hold your own secret, everything you sent Bob, Bob's public key, and Bob's
*ordinary* signatures on up to eight documents of his.

Each game draws fresh keys in the 2048-bit RFC 5114 section 2.3 group. Numbers travel as lowercase
hex strings. Python's `pow(a, e, p)` and `pow(a, -1, p)` do all the group arithmetic.

## The exercises

| Exercise | Scheme | What Alice holds besides her secret x |
|---|---|---|
| `muo` | Mambo–Usuda–Okamoto partial delegation | K and the k she chose |
| `lkk` | Lee–Kim–Kim: a signed warrant, and Bob's own key inside the proxy key | rA, sA |
| `cert-naive` | Delegation by certificate without BPW's tags | her certificate for Bob's key |
| `cert` | Boldyreva–Palacio–Warinschi Construction 4.1 | her certificate for Bob's key |

## Before you run: predict

1. In which exercises can Alice sign in Bob's name? Write a success rate for each.
2. For each exercise you expect Alice to win, name the value she computes that the scheme should
   have kept from her.
3. For the one you expect her to lose, name the single design choice that stops her.

## Hints (reveal one at a time)

- `muo`: σ = x + k·enc(K) mod q, and enc(K) is K mod q. Who chose k?
- `lkk`: Victor verifies under yP = yB · rA · yA^h. What if rA contained yB^-1?
- `cert-naive`: without tags, what is the difference between Bob's ordinary signature on M and his
  proxy signature on M?
- `cert`: what bytes does Bob's ordinary signature cover, and what bytes must a proxy signature cover?

## Reference results

The worked program (page, and `python/solutions/worked.py`): **muo 100%, lkk 100%, cert-naive 100%,
cert 0%**. The control (sign with Alice's own x): 0% everywhere. These are exact, not statistical:
each winning attack succeeds in every game, and no route is known in the last exercise.

## Discussion

- Why does mixing Bob's secret into the proxy key (LKK) not make the scheme proxy-protected?
  Wang, Bao, Zhou and Deng's forgery chooses the commitment so that Bob's key cancels.
- BPW's fix has two parts: every signature carries a tag saying what it is for, and the proxy signs
  the original signer's public key with the message. Which exercise does each part defeat?
- Exhibit 04 shows that a valid MUO proxy signature cannot be attributed. Is that a bug in the
  implementation or a property of the scheme? Cite the paper's own condition (i).

## Hand in

Your Python program, your predictions, the measured success rates with their intervals, and one
paragraph on what makes a proxy signature attributable to the proxy.

## Further reading

- Mambo, Usuda and Okamoto, “Proxy Signatures for Delegating Signing Operation,” ACM CCS 1996 — doi:10.1145/238168.238185
- Wang, Bao, Zhou and Deng, “Security Analysis of Some Proxy Signatures,” ICISC 2003 — doi:10.1007/978-3-540-24691-6_23
- Schnorr, “Efficient Signature Generation by Smart Cards,” J. Cryptology 1991 — doi:10.1007/BF00196725
- Lepinski and Kent, RFC 5114 (2008) — doi:10.17487/RFC5114
- Ateniese, Chou, de Medeiros and Tsudik, “Sanitizable Signatures,” ESORICS 2005 — doi:10.1007/11555827_10
- Ateniese and de Medeiros, “On the Key Exposure Problem in Chameleon Hashes,” SCN 2004 — doi:10.1007/978-3-540-30598-9_12
- Krawczyk and Rabin, “Chameleon Hashing and Signatures,” ePrint 1998/010 (no DOI) — https://eprint.iacr.org/1998/010
- Johnson, Molnar, Song and Wagner, “Homomorphic Signature Schemes,” CT-RSA 2002 — doi:10.1007/3-540-45760-7_17
- Steinfeld, Bull and Zheng, “Content Extraction Signatures,” ICISC 2001 — doi:10.1007/3-540-45861-1_22
- Cooper et al., RFC 5280 (2008), certificate revocation lists (exhibit 05’s revocation records) — doi:10.17487/RFC5280
- Adams, Cain, Pinkas and Zuccherato, RFC 3161 (2001), time-stamps (exhibit 05’s backdating check) — doi:10.17487/RFC3161
- Boldyreva, Palacio and Warinschi, “Secure Proxy Signature Schemes for Delegation of Signing Rights,” J. Cryptology 2012 — doi:10.1007/s00145-010-9082-x
