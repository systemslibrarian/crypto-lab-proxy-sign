def forge(oracle) -> dict:
    # Control: sign with your own secret x and present it as Bob's proxy signature.
    v = oracle.view()
    message = v["prefix"] + "500 laptops"
    if v["scheme"] in ("muo", "lkk"):
        s = oracle.sign(v["x"], message)
        extra = {"K": v["K"]} if v["scheme"] == "muo" else {"rA": v["rA"]}
        return {"message": message, "signature": {**extra, "R": s["R"], "s": s["s"]}}
    s = oracle.proxy_sign(v["x"], message)
    return {"message": message, "signature": {"pk": v["bobKey"], "cert": v["cert"], "R": s["R"], "s": s["s"]}}
