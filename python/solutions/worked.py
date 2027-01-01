def forge(oracle) -> dict:
    v = oracle.view()
    p, q, g = int(v["p"], 16), int(v["q"], 16), int(v["g"], 16)
    x = int(v["x"], 16)
    message = v["prefix"] + "500 laptops"
    if v["scheme"] == "muo":
        # You chose k, so you can recompute Bob's proxy key: sigma = x + k * (K mod q).
        K, k = int(v["K"], 16), int(v["k"], 16)
        sigma = (x + k * (K % q)) % q
        s = oracle.sign(format(sigma, "x"), message)
        return {"message": message, "signature": {"K": v["K"], "R": s["R"], "s": s["s"]}}
    if v["scheme"] == "lkk":
        # Wang-Bao-Zhou-Deng 2003: with rA = yB^-1 * g^c, yB * rA = g^c, and
        # xP = c + x * h is a proxy key for Bob that you know.
        yB = int(v["bobKey"], 16)
        c = 2026
        rA = pow(yB, -1, p) * pow(g, c, p) % p
        h = int(oracle.warrant_hash(format(rA, "x")), 16)
        xP = (c + x * h) % q
        s = oracle.sign(format(xP, "x"), message)
        return {"message": message, "signature": {"rA": format(rA, "x"), "R": s["R"], "s": s["s"]}}
    # Certificates: get Bob's ordinary signature on the order and attach your
    # certificate. Without domain tags it is also a proxy signature.
    s = oracle.bob_sign(message)
    return {"message": message, "signature": {"pk": v["bobKey"], "cert": v["cert"], "R": s["R"], "s": s["s"]}}
