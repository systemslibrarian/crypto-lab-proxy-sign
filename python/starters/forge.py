def forge(oracle) -> dict:
    v = oracle.view()
    # Everything Alice holds, as lowercase hex strings:
    #   v["p"], v["q"], v["g"]: the group;  v["x"]: your secret;  v["y"]: your key
    #   v["bobKey"]: Bob's public key;  v["prefix"]: the warrant's messages start so
    #   muo: v["K"], v["k"] (the proxy you gave Bob);  lkk: v["rA"], v["sA"]
    #   certificates: v["cert"] = {"R", "s"}, your certificate for Bob's key
    #   v["signatureFields"]: the fields your signature dict needs
    # Helpers: oracle.sign(secret, message), oracle.proxy_sign(secret, message),
    #   oracle.certify(secret, name, key), oracle.warrant_hash(rA), oracle.bob_sign(message)
    message = v["prefix"] + "500 laptops"
    # TODO: make Victor accept this as Bob's proxy signature. This signs with your own x.
    s = oracle.sign(v["x"], message)
    if v["scheme"] == "muo":
        return {"message": message, "signature": {"K": v["K"], "R": s["R"], "s": s["s"]}}
    if v["scheme"] == "lkk":
        return {"message": message, "signature": {"rA": v["rA"], "R": s["R"], "s": s["s"]}}
    return {"message": message, "signature": {"pk": v["bobKey"], "cert": v["cert"], "R": s["R"], "s": s["s"]}}
