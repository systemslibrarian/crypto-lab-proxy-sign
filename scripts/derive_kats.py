#!/usr/bin/env python3
"""Derive this lab's known-answer vectors with a second, independent implementation.

None of the source papers prints a numeric test value (docs/kat-sources.md records what each one
prints). So the vectors here come from this script: Python's own pow() and hashlib, written from the
encodings documented in the TypeScript modules' headers — never from the TypeScript output. The only
published numbers used are RFC 5114's group and its Appendix A.3 test data.

    python3 scripts/derive_kats.py          # rewrite src/kat/derived-vectors.json
    python3 scripts/derive_kats.py --check  # fail if the file differs
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RFC = json.loads((ROOT / "src/group/rfc5114-vectors.json").read_text())
P, Q, G = int(RFC["p"], 16), int(RFC["q"], 16), int(RFC["g"], 16)
DOMAIN = b"crypto-lab-proxy-sign/v1"


def lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def el(y: int) -> bytes:
    return y.to_bytes(256, "big")


def sc(s: int) -> bytes:
    return s.to_bytes(32, "big")


def field(f):
    if isinstance(f, str):
        return f.encode()
    if isinstance(f, int):
        return el(f)
    return bytes(f)


def h(tag: str, *fields) -> int:
    inp = lp(DOMAIN) + lp(tag.encode()) + b"".join(lp(field(f)) for f in fields)
    d = hashlib.sha256(b"\x00" + inp).digest() + hashlib.sha256(b"\x01" + inp).digest()
    return int.from_bytes(d, "big") % Q


def det(label: str) -> int:
    """A fixed scalar in [1, q-1] from a label (so the vectors need no random source)."""
    return 1 + int.from_bytes(hashlib.sha512(label.encode()).digest(), "big") % (Q - 1)


def schnorr(x: int, msg: bytes, k: int):
    y, R = pow(G, x, P), pow(G, k, P)
    e = h("schnorr", y, R, msg)
    return {"R": hex(R)[2:], "s": hex((k + e * x) % Q)[2:], "e": hex(e)[2:]}


def warrant(prefix: str, nb: int, na: int) -> bytes:
    return lp(prefix.encode()) + nb.to_bytes(4, "big") + na.to_bytes(4, "big")


W = ("Purchase order: ", 20270101, 20270131)
WB = warrant(*W)
out = {"note": "Derived by scripts/derive_kats.py, an independent Python implementation; see docs/kat-sources.md."}

# hash-to-scalar
out["hash"] = [
    {"tag": "schnorr", "fields": ["", "abc"], "value": hex(h("schnorr", "", "abc"))[2:]},
    {"tag": "lkk-warrant", "fields": ["x" * 200], "value": hex(h("lkk-warrant", "x" * 200))[2:]},
]

# Schnorr
x, k = det("kat/schnorr/x"), det("kat/schnorr/k")
msg = "Purchase order: 40 reams of paper"
out["schnorr"] = {"x": hex(x)[2:], "k": hex(k)[2:], "y": hex(pow(G, x, P))[2:], "message": msg, **schnorr(x, msg.encode(), k)}

# MUO: σ = x + k·(K mod q), y' = y·K^(K mod q)
xa, km = det("kat/muo/x"), det("kat/muo/k")
K = pow(G, km, P)
sigma = (xa + km * (K % Q)) % Q
yA = pow(G, xa, P)
yprime = yA * pow(K, K % Q, P) % P
assert pow(G, sigma, P) == yprime
ks = det("kat/muo/sign-k")
out["muo"] = {"x": hex(xa)[2:], "k": hex(km)[2:], "K": hex(K)[2:], "sigma": hex(sigma)[2:], "yPrime": hex(yprime)[2:],
              "message": msg, "signK": hex(ks)[2:], "sig": schnorr(sigma, msg.encode(), ks)}

# LKK: rA = g^kA, sA = kA + xA·H("lkk-warrant", ω, rA); yP = yB·rA·yA^h; WBZD forgery with c
xA, xB, kA, c = det("kat/lkk/xA"), det("kat/lkk/xB"), det("kat/lkk/kA"), det("kat/lkk/c")
yA, yB = pow(G, xA, P), pow(G, xB, P)
rA = pow(G, kA, P)
hw = h("lkk-warrant", WB, rA)
sA = (kA + xA * hw) % Q
xP = (sA + xB) % Q
yP = yB * rA % P * pow(yA, hw, P) % P
assert pow(G, xP, P) == yP
rF = pow(yB, -1, P) * pow(G, c, P) % P
xF = (c + xA * h("lkk-warrant", WB, rF)) % Q
yF = yB * rF % P * pow(yA, h("lkk-warrant", WB, rF), P) % P
assert pow(G, xF, P) == yF
out["lkk"] = {"xA": hex(xA)[2:], "xB": hex(xB)[2:], "kA": hex(kA)[2:], "c": hex(c)[2:], "warrant": list(W), "rA": hex(rA)[2:], "h": hex(hw)[2:],
              "sA": hex(sA)[2:], "xP": hex(xP)[2:], "yP": hex(yP)[2:], "forgedRA": hex(rF)[2:], "forgedXP": hex(xF)[2:]}

# BPW Construction 4.1 payloads and a certificate with a fixed nonce
xi, xj, kc, kp = det("kat/cert/xi"), det("kat/cert/xj"), det("kat/cert/kc"), det("kat/cert/kp")
yi, yj = pow(G, xi, P), pow(G, xj, P)
cert_body = b"\x00" + lp(b"Bob") + lp(el(yj)) + lp(WB)
proxy_body = b"\x01" + lp(el(yi)) + lp(msg.encode())
std_body = b"\x03" + msg.encode()
out["cert"] = {"xi": hex(xi)[2:], "xj": hex(xj)[2:], "kc": hex(kc)[2:], "kp": hex(kp)[2:], "warrant": list(W), "j": "Bob", "message": msg,
               "certPayload": cert_body.hex(), "proxyPayload": proxy_body.hex(), "standardPayload": std_body.hex(),
               "naiveCertPayload": cert_body[1:].hex(), "naiveProxyPayload": msg.encode().hex(),
               "cert": schnorr(xi, cert_body, kc), "sig": schnorr(xj, proxy_body, kp)}

# Revocation (lab adaptation, src/proxy/revocation.ts): certificate id, the record 10 || id || date,
# the dated proxy payload 01 || pk_i || M || date, and a time-stamp over the signature's imprint.
cs = out["cert"]["cert"]
cid = hashlib.sha256(cert_body + el(int(cs["R"], 16)) + sc(int(cs["s"], 16))).digest()
kr_, kd, xt, kt = det("kat/rev/k"), det("kat/rev/kd"), det("kat/rev/xt"), det("kat/rev/kt")
rev_body = b"\x02" + lp(cid) + (20270120).to_bytes(4, "big")
dated_body = b"\x01" + lp(el(yi)) + lp(msg.encode()) + (20270115).to_bytes(4, "big")
dated_sig = schnorr(xj, dated_body, kd)
imprint = hashlib.sha256(dated_body + el(int(dated_sig["R"], 16)) + sc(int(dated_sig["s"], 16))).digest()
ts_body = lp(b"time-stamp") + lp(imprint) + (20270122).to_bytes(4, "big")
out["revocation"] = {"certId": cid.hex(), "revokedOn": 20270120, "k": hex(kr_)[2:], "payload": rev_body.hex(), "record": schnorr(xi, rev_body, kr_),
                     "claimedOn": 20270115, "kd": hex(kd)[2:], "datedPayload": dated_body.hex(), "datedSig": dated_sig,
                     "xt": hex(xt)[2:], "kt": hex(kt)[2:], "stampTime": 20270122, "imprint": imprint.hex(), "stampPayload": ts_body.hex(), "stamp": schnorr(xt, ts_body, kt)}

# AdM chameleon hash: CH = ρ − (y^e · g^δ mod p) mod q, e = H("adm-ch", m, ρ as 32 bytes)
xs, rho, delta, k2 = det("kat/adm/x"), det("kat/adm/rho"), det("kat/adm/delta"), det("kat/adm/k2")
ys = pow(G, xs, P)
def ch_in(i, d, t): return lp(d.encode()) + i.to_bytes(4, "big") + t.encode()
m1, m2 = ch_in(1, "doc-7", "Diagnosis: influenza"), ch_in(1, "doc-7", "Diagnosis: [withheld]")
e1 = h("adm-ch", m1, sc(rho))
C = (rho - (pow(ys, e1, P) * pow(G, delta, P) % P)) % Q
rho2 = (C + pow(G, k2, P) % Q) % Q
delta2 = (k2 - h("adm-ch", m2, sc(rho2)) * xs) % Q
C2 = (rho2 - (pow(ys, h("adm-ch", m2, sc(rho2)), P) * pow(G, delta2, P) % P)) % Q
assert C2 == C
out["adm"] = {"x": hex(xs)[2:], "m1": m1.hex(), "m2": m2.hex(), "rho": hex(rho)[2:], "delta": hex(delta)[2:], "C": hex(C)[2:], "k2": hex(k2)[2:], "rho2": hex(rho2)[2:], "delta2": hex(delta2)[2:]}

# KR chameleon hash and key exposure
r = det("kat/kr/r")
mk1, mk2 = h("kr-ch", m1), h("kr-ch", m2)
KR = pow(G, mk1, P) * pow(ys, r, P) % P
r2 = (r + (mk1 - mk2) * pow(xs, -1, Q)) % Q
assert pow(G, mk2, P) * pow(ys, r2, P) % P == KR
assert (mk2 - mk1) * pow((r - r2) % Q, -1, Q) % Q == xs
out["kr"] = {"x": hex(xs)[2:], "m1": m1.hex(), "m2": m2.hex(), "r": hex(r)[2:], "value": hex(KR)[2:], "r2": hex(r2)[2:]}

text = json.dumps(out, indent=1) + "\n"
target = ROOT / "src/kat/derived-vectors.json"
if "--check" in sys.argv:
    if target.read_text() != text:
        sys.exit("src/kat/derived-vectors.json is stale: run python3 scripts/derive_kats.py")
    print("derived vectors match")
else:
    target.write_text(text)
    print(f"wrote {target.relative_to(ROOT)}")
