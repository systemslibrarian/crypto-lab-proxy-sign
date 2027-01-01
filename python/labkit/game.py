"""The Proxy Sign Challenge, written again in plain Python.

This file does not import or translate the page's code. It follows the encodings the lab documents
(src/group/bytes.ts, group.ts, schnorr.ts and the scheme modules) so that the same 320 random bytes
give the same game on the page and here; python/fixtures/cases.json checks that they do.

You are Alice, the original signer. Make Victor accept a proxy signature by Bob on a message Bob
never signed. Exact best success: muo 1, lkk 1, cert-naive 1, cert 0.
"""

import hashlib
import secrets

# RFC 5114 section 2.3: the 2048-bit MODP group with a 256-bit prime-order subgroup.
P = int(
    "87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA30"
    "16C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B"
    "6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0E"
    "F13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026"
    "C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F"
    "693877FAD7EF09CADB094AE91E1A1597", 16)
G = int(
    "3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555"
    "BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B"
    "777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55"
    "A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915"
    "B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C32F63078490F00EF8D647D148D4795451"
    "5E2327CFEF98C582664B4C0F6CC41659", 16)
Q = int("8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3", 16)
DOMAIN = b"crypto-lab-proxy-sign/v1"

EXERCISES = {
    "muo": "MUO partial delegation",
    "lkk": "LKK: a signed warrant and Bob's own key",
    "cert-naive": "Naive delegation by certificate",
    "cert": "BPW delegation by certificate",
}
SCHEME = {"muo": "muo", "lkk": "lkk", "cert-naive": "naive", "cert": "bpw"}
FIELDS = {"muo": ["K", "R", "s"], "lkk": ["rA", "R", "s"], "cert-naive": ["pk", "cert", "R", "s"], "cert": ["pk", "cert", "R", "s"]}
GAME_BYTES = 5 * 64
MAX_BOB = 8
MAX_HELPERS = 64
TODAY = 20270115
PREFIX, NOT_BEFORE, NOT_AFTER = "Purchase order: ", 20270101, 20270131
PROXY = "Bob"


class GameError(Exception):
    """A broken rule: the game (and the batch) stops."""


def lp(b):
    return len(b).to_bytes(4, "big") + b


def element(y):
    return y.to_bytes(256, "big")


def scalar32(s):
    return s.to_bytes(32, "big")


def _field(f):
    if isinstance(f, str):
        return f.encode()
    if isinstance(f, int):
        return element(f)
    return bytes(f)


def hash_to_scalar(tag, *fields):
    """lp(DOMAIN) || lp(tag) || lp(field)...; SHA-256(0||in) || SHA-256(1||in), mod q."""
    data = lp(DOMAIN) + lp(tag.encode()) + b"".join(lp(_field(f)) for f in fields)
    d = hashlib.sha256(b"\x00" + data).digest() + hashlib.sha256(b"\x01" + data).digest()
    return int.from_bytes(d, "big") % Q


def scalar_from(block):
    return 1 + int.from_bytes(block, "big") % (Q - 1)


def in_subgroup(y):
    return 1 < y < P and pow(y, Q, P) == 1


def schnorr_sign(x, payload, k):
    y, r = pow(G, x, P), pow(G, k, P)
    e = hash_to_scalar("schnorr", y, r, payload)
    return r, (k + e * x) % Q


def schnorr_verify(y, payload, r, s):
    if not (in_subgroup(y) and in_subgroup(r) and 0 <= s < Q):
        return False
    return pow(G, s, P) == r * pow(y, hash_to_scalar("schnorr", y, r, payload), P) % P


def warrant_bytes():
    return lp(PREFIX.encode()) + NOT_BEFORE.to_bytes(4, "big") + NOT_AFTER.to_bytes(4, "big")


def warrant_hash(r_a):
    return hash_to_scalar("lkk-warrant", warrant_bytes(), r_a)


def standard_payload(message, mode):
    return (b"\x03" + message.encode()) if mode == "bpw" else message.encode()


def cert_payload(name, key, mode):
    body = lp(name.encode()) + lp(element(key)) + lp(warrant_bytes())
    return (b"\x00" + body) if mode == "bpw" else body


def proxy_payload(y_a, message, mode):
    return (b"\x01" + lp(element(y_a)) + lp(message.encode())) if mode == "bpw" else message.encode()


def in_space(message):
    return message.startswith(PREFIX) and NOT_BEFORE <= TODAY <= NOT_AFTER


def _hex(v):
    return isinstance(v, str) and 0 < len(v) <= 520 and all(c in "0123456789abcdef" for c in v)


class ProxyGame:
    """One game. Methods mirror the page's oracle; numbers travel as lowercase hex strings."""

    def __init__(self, exercise="muo", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        if random_bytes is None:
            random_bytes = secrets.token_bytes
        raw = random_bytes(GAME_BYTES)
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        block = [bytes(raw[64 * i:64 * (i + 1)]) for i in range(5)]
        self.exercise = exercise
        self.mode = "bpw" if exercise == "cert" else "naive"
        self._xa, self._k, self._xb, self._ka = (scalar_from(b) for b in block[:4])
        self._seed = int.from_bytes(block[4], "big")
        self._counter = 0
        self.ya, self.yb = pow(G, self._xa, P), pow(G, self._xb, P)
        self.K = pow(G, self._k, P)
        self.r_a = pow(G, self._ka, P)
        self.s_a = (self._ka + self._xa * warrant_hash(self.r_a)) % Q
        self.cert = schnorr_sign(self._xa, cert_payload(PROXY, self.yb, self.mode), self._nonce()) if exercise.startswith("cert") else None
        self.calls = 0
        self._bob = 0
        self._helpers = 0
        self._closed = False
        self._failure = None

    def _nonce(self):
        self._counter += 1
        return 1 + hash_to_scalar("game-nonce", format(self._seed, "x"), str(self._counter)) % (Q - 1)

    def _fail(self, message):
        self._failure = self._failure or GameError(message)
        raise self._failure

    def _open(self):
        if self._failure:
            raise self._failure
        if self._closed:
            raise GameError("This game is already closed.")
        self.calls += 1

    def _args(self, argument, n):
        a = [] if argument is None else (argument if isinstance(argument, list) else [argument])
        if len(a) != n:
            self._fail("Wrong arguments.")
        return a

    def _secret(self, v):
        if not _hex(v):
            self._fail("Numbers travel as lowercase hexadecimal strings.")
        return int(v, 16) % Q

    def _message(self, v):
        if not (isinstance(v, str) and len(v) <= 200):
            self._fail("A message is a string of at most 200 characters.")
        return v

    def _helper(self):
        self._helpers += 1
        if self._helpers > MAX_HELPERS:
            self._fail("Too many helper calls.")

    @staticmethod
    def _sig(rs):
        return {"R": format(rs[0], "x"), "s": format(rs[1], "x")}

    def view(self, argument=None):
        self._open()
        self._args(argument, 0)
        e = self.exercise
        return {
            "scheme": SCHEME[e], "p": format(P, "x"), "q": format(Q, "x"), "g": format(G, "x"),
            "x": format(self._xa, "x"), "y": format(self.ya, "x"), "bobKey": format(self.yb, "x"),
            "prefix": PREFIX, "notBefore": NOT_BEFORE, "notAfter": NOT_AFTER, "today": TODAY,
            "K": format(self.K, "x") if e == "muo" else None, "k": format(self._k, "x") if e == "muo" else None,
            "rA": format(self.r_a, "x") if e == "lkk" else None, "sA": format(self.s_a, "x") if e == "lkk" else None,
            "cert": self._sig(self.cert) if self.cert else None, "signatureFields": list(FIELDS[e]),
        }

    def bob_sign(self, argument):
        self._open()
        (m,) = self._args(argument, 1)
        m = self._message(m)
        if self._bob >= MAX_BOB:
            self._fail("Bob signs at most 8 documents in a game.")
        self._bob += 1
        return self._sig(schnorr_sign(self._xb, standard_payload(m, self.mode), self._nonce()))

    def sign(self, argument):
        self._open()
        secret, m = self._args(argument, 2)
        self._helper()
        return self._sig(schnorr_sign(self._secret(secret), self._message(m).encode(), self._nonce()))

    def proxy_sign(self, argument):
        self._open()
        secret, m = self._args(argument, 2)
        if not self.exercise.startswith("cert"):
            self._fail("That helper does not apply to this exercise.")
        self._helper()
        return self._sig(schnorr_sign(self._secret(secret), proxy_payload(self.ya, self._message(m), self.mode), self._nonce()))

    def certify(self, argument):
        self._open()
        secret, name, key = self._args(argument, 3)
        if not self.exercise.startswith("cert"):
            self._fail("That helper does not apply to this exercise.")
        if not (isinstance(name, str) and len(name) <= 40) or not _hex(key):
            self._fail("Wrong arguments.")
        self._helper()
        return self._sig(schnorr_sign(self._secret(secret), cert_payload(name, int(key, 16) % P, self.mode), self._nonce()))

    def warrant_hash(self, argument):
        self._open()
        (r,) = self._args(argument, 1)
        if self.exercise != "lkk":
            self._fail("That helper does not apply to this exercise.")
        if not _hex(r):
            self._fail("Numbers travel as lowercase hexadecimal strings.")
        self._helper()
        return format(warrant_hash(int(r, 16) % P), "x")

    def _parse(self, answer):
        fields = FIELDS[self.exercise]
        ok = isinstance(answer, dict) and set(answer) == {"message", "signature"} and isinstance(answer["message"], str) \
            and len(answer["message"]) <= 200 and isinstance(answer["signature"], dict) and set(answer["signature"]) == set(fields)
        if ok:
            for f in fields:
                v = answer["signature"][f]
                if f == "cert":
                    ok = ok and isinstance(v, dict) and set(v) == {"R", "s"} and _hex(v["R"]) and _hex(v["s"])
                else:
                    ok = ok and _hex(v)
        if not ok:
            self._fail("Return {\"message\": str, \"signature\": dict} with this exercise's signature fields.")
        return answer

    def accepts(self, answer):
        """Victor's verdict, with Bob as the proxy."""
        m, s = answer["message"], answer["signature"]
        r, sv = int(s["R"], 16), int(s["s"], 16)
        if self.exercise == "muo":
            k_el = int(s["K"], 16)
            if not in_subgroup(k_el) or k_el != self.K:
                return False
            return schnorr_verify(self.ya * pow(k_el, k_el % Q, P) % P, m.encode(), r, sv)
        if self.exercise == "lkk":
            r_a = int(s["rA"], 16)
            if not (in_space(m) and in_subgroup(r_a)):
                return False
            y_p = self.yb * r_a % P * pow(self.ya, warrant_hash(r_a), P) % P
            return schnorr_verify(y_p, m.encode(), r, sv)
        pk = int(s["pk"], 16)
        c = s["cert"]
        return (schnorr_verify(self.ya, cert_payload(PROXY, pk, self.mode), int(c["R"], 16), int(c["s"], 16))
                and pk == self.yb and schnorr_verify(pk, proxy_payload(self.ya, m, self.mode), r, sv) and in_space(m))

    def finish(self, answer):
        if self._failure:
            raise self._failure
        if self._closed:
            raise GameError("This game is already closed.")
        a = self._parse(answer)
        self._closed = True
        return self.accepts(a)
