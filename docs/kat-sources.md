# Known-answer sources (what the papers print, and where this lab's vectors come from)

The owner's standing instruction for this lab: copy the test values from the papers first. Every
source below was read from the owner's Master Catalog copy (Google Drive) on 2026-12-31 and searched
for worked examples and printed numbers (a search for every run of six or more digits, then a read
of each example or appendix section). Result: **none of the proxy-signature or sanitizable/redactable
signature papers prints a numeric test value.** The only published numbers this lab uses are RFC
5114's. Everything else is derived by a separate implementation, `scripts/derive_kats.py` (Python,
`pow()` and `hashlib`, written from the encodings documented in the TypeScript headers — never from
the TypeScript output), and written to `src/kat/derived-vectors.json`, which `npm run test:python`
checks is reproducible.

## What each source prints

| Source (catalog ID) | Worked examples or numbers printed | Used as a test |
|---|---|---|
| Mambo, Usuda, Okamoto, ACM CCS 1996 (CL10407) | No numeric values. Section 3.1 (Basic Protocol) gives the equations σ = s + kK mod p−1 and congruence (1), g^σ ≡ v·K^K mod p; section 3.2 gives a worked *relation*: choosing u = (p−1)/2, i.e. U = −1 mod p, a proxy for v derives a proxy for v^−1 (Nyberg's observation). The appendix tables count modular multiplications (e.g. verification 1921 vs 2562 for ElGamal), not test values. | The equations, as acceptance check A (100 seeded delegations). The U = −1 relation lives in the full group Z_p^* with exponents mod p−1; this lab works in the order-q subgroup, where −1 is not an element, so it is not tested. |
| Boldyreva, Palacio, Warinschi (EP2003-0096; ePrint 2003/096 read, journal version J. Cryptology 25(1) 2012 cited) | No numeric values. Construction 4.1 (section 4) gives the exact message formats 11‖M, 00‖j‖pk_j‖ω, 01‖pk_i‖M; Construction 6.1 and Appendix B give Triple Schnorr and KPW symbolically. | The formats, as byte-exact payload KATs derived in Python (`cert` in derived-vectors.json). |
| Wang, Bao, Zhou, Deng, ICISC 2003 (EP2003-0196) | No numeric values. Section 3.1 gives the LKK equations and the original signer's forgery rA = yB^−1·g^c, xP = c + xA·h(mw, rA), with the algebraic check. | The forgery, as a KAT with fixed c (`lkk`) and as exhibit 04. |
| Dong, Liu, Chen, “Cryptanalysis of LKK proxy signature” (EP2003-0200, ePrint 2003/200) | No numeric values. | Not reproduced (see accuracy-findings.md): its conversion needs a challenge that does not hash the public key. |
| Schnorr, J. Cryptology 1991 (CL17487) | No test vectors; security-level arithmetic only. | — |
| RFC 5114, 2008 | **Yes.** Section 2.3 prints p (2048 bits), g and q (256 bits); Appendix A.3 prints xA, yA, xB, yB and Z for that group. | `src/group/rfc5114-vectors.json` (parsed from the RFC text), unit test `RFC 5114 A.3 KAT`: yA = g^xA, yB = g^xB, Z = yB^xA = yA^xB. |
| Ateniese, Chou, de Medeiros, Tsudik, ESORICS 2005 (CL22372) | No test vectors. Section 6 reports timings of their implementation, not values. Section 4.2 gives the signed format; section 4.3 the AdM hash and collision. | The construction; AdM vectors derived in Python (`adm`). |
| Ateniese, de Medeiros, SCN 2004 (EP2004-0243) | No numeric values. Section 4 gives the hash r − (y^e·g^s mod p) mod q and its collision algorithm. | Cross-checked against ACdMT section 4.3 (same scheme). |
| Krawczyk, Rabin, ePrint 1998/010 (EP1998-0010) | No numeric values. | KR vectors and key extraction derived in Python (`kr`). |
| Johnson, Molnar, Song, Wagner, CT-RSA 2002 (CL29925) | No numeric values. | Not computed in this lab (redactable signatures are described only). |
| Steinfeld, Bull, Zheng, ICISC 2001 (EP2002-0016) | No test vectors; a size estimate in section 6 (e.g. 64-bit submessage lengths), not values. | Not computed in this lab. |
| Kim, Park, Won, “Proxy signatures, revisited,” ICICS 1997 | Not in the Master Catalog and not obtained; the scheme is known here only through BPW Appendix B. Nothing was copied from it. | — |

## The derived vectors (`src/kat/derived-vectors.json`)

Fixed secrets and nonces are `1 + SHA-512(label) mod (q−1)` for a label such as `kat/muo/k`, so the
file needs no random source. Each block, and the unit test that checks the TypeScript against it:

- `hash` — two hash-to-scalar values, one with a 200-byte field (more than three SHA-256 blocks):
  `hash to scalar: the derived vectors…`.
- `schnorr` — y, the challenge e, R and s for a fixed x and k: `KAT: the derived Schnorr vector…`.
- `muo` — K, σ, y′ and a proxy signature under σ: `KAT: σ = x + k·(K mod q)…`.
- `lkk` — h, sA, xP, yP and the WBZD forged rA and xP for fixed c: `KAT: LKK warrant signature…`.
- `cert` — the tagged and untagged payloads, a certificate and a proxy signature with fixed nonces:
  `KAT: the tagged payloads…`.
- `adm` — an AdM hash value and a trapdoor collision: `KAT: the AdM hash value…`.
- `kr` — a KR value, a collision and the recovered trapdoor: `KAT: Krawczyk–Rabin value…`.

Block and sponge primitives: SHA-256 is checked against node:crypto on inputs of 0 to 300 bytes
(up to five blocks), and every hash-to-scalar input is at least two SHA-256 blocks long.
