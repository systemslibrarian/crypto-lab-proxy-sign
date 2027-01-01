# Proxy Sign — Python kit

Play Alice, the original signer, and try to make Victor accept a proxy signature by Bob on an order
Bob never signed — in plain Python.

```bash
python run_game.py starters/forge.py --exercise muo
python run_game.py solutions/worked.py --exercise lkk --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def forge(oracle) -> dict:` and returns
`{"message": str, "signature": dict}`. The oracle offers:

- `oracle.view()` — everything Alice holds: the group (`p`, `q`, `g`), her secret `x` and key `y`,
  Bob's key `bobKey`, the warrant (`prefix`, `notBefore`, `notAfter`), what she sent Bob
  (`K` and `k` in `muo`, `rA` and `sA` in `lkk`, `cert` in the certificate exercises), and the
  fields your signature dict needs (`signatureFields`);
- `oracle.bob_sign(message)` — Bob's ordinary signature `{"R", "s"}` on a document (at most 8);
- helpers Alice could compute herself: `oracle.sign(secret, message)`,
  `oracle.proxy_sign(secret, message)`, `oracle.certify(secret, name, key)` and
  `oracle.warrant_hash(rA)` (at most 64 calls in all).

Every number is a lowercase hex string. As on the page, your program runs in a separate Python
process. A bad argument, too many calls, a malformed answer, an exception or more than 4 seconds
ends the whole run.

## Exercises

- `muo`: Mambo–Usuda–Okamoto partial delegation.
- `lkk`: the Lee–Kim–Kim scheme — a signed warrant, and Bob's own secret inside the proxy key.
- `cert-naive`: delegation by certificate without Boldyreva–Palacio–Warinschi's tags.
- `cert`: BPW Construction 4.1.

## Files

- `labkit/game.py` — the game, written again in plain Python from the encodings the lab documents
  (it does not translate the page's code). The same 320 random bytes give the same game here and
  on the page.
- `fixtures/cases.json` — eight games the page ran from fixed bytes: the view, each program's answer
  and Victor's verdict. The tests rebuild each game here and must agree on all three.
- `starters/forge.py` — signs with Alice's own key: never a win.
- `solutions/worked.py` — recompute the MUO proxy key, cancel Bob's key in LKK, repackage Bob's
  ordinary signature: success 1, 1, 1, 0.
- `solutions/control.py` — sign with Alice's own key: never a win.
