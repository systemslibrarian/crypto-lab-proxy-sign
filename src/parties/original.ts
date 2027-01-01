/**
 * The original signer. Its secret x lives in a private field and never leaves this module except
 * folded into σ = x + k·enc(K) (MUO) or sA (LKK). Invariant 2: what it sends is listed in `sent`,
 * and a unit test scans that list for x and for the proxy's secret.
 */
import * as muo from '../proxy/muo';
import * as lkk from '../proxy/lkk';
import * as cert from '../proxy/cert';
import * as rev from '../proxy/revocation';
import { gExp, hashToScalar, Q, scalarBytes, scalarFrom } from '../group/group';
import { sign, type Signature } from '../group/schnorr';
import { enc } from '../group/bytes';
import type { Warrant } from '../proxy/warrant';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export class OriginalSigner {
  readonly name: string;
  readonly y: bigint;
  readonly #x: bigint;
  /** The k of every MUO proxy it issued, keyed by K (hex). The original must keep these to revoke — and can reuse them. */
  readonly #issued = new Map<string, bigint>();
  /** Secret keys it knows besides x: in certificate mode, none. */
  readonly #keyring: bigint[] = [];
  readonly #random: RandomBytes;
  readonly sent: unknown[] = [];

  constructor(name: string, random: RandomBytes = DEFAULT_BYTES) {
    this.name = name;
    this.#random = random;
    this.#x = scalarFrom(random(64));
    this.y = gExp(this.#x);
  }

  /** MUO Step 1–2: (σ, K) for a proxy, sent over a secure channel. */
  muoDelegate(): muo.MuoProxy {
    const d = muo.delegate(this.#x, this.#random);
    this.#issued.set(d.K.toString(16), d.k);
    const out = { sigma: d.sigma, K: d.K };
    this.sent.push(out);
    return out;
  }

  /** The flaw: recompute the proxy key it issued for K and sign M itself. */
  muoSignAsProxy(K: bigint, message: string): muo.MuoSignature {
    const k = this.#issued.get(K.toString(16));
    if (k === undefined) throw new Error('No proxy with that K was issued by this signer.');
    return muo.proxySign(muo.proxyKey(this.#x, k).sigma, K, message, this.#random);
  }

  /** LKK: a Schnorr signature on the warrant, sent to the proxy. */
  lkkDelegate(w: Warrant): lkk.LkkDelegation {
    const d = lkk.delegate(this.#x, w, this.#random);
    this.sent.push(d);
    return d;
  }

  /** WBZD 2003, section 3.1: a proxy key for yB that the original knows, then a "proxy" signature. */
  lkkFrame(yB: bigint, w: Warrant, message: string): lkk.LkkSignature {
    const forged = lkk.forgeProxyKey(this.#x, yB, w, scalarFrom(this.#random(64)));
    return { warrant: w, rA: forged.rA, sig: sign(forged.xP, enc(message), this.#random) };
  }

  /** BPW Construction 4.1: a certificate binding the proxy's name, the proxy's OWN public key and ω. */
  certDesignate(j: string, pkj: bigint, w: Warrant, mode: cert.CertMode): Signature {
    // [extension] point: a threshold proxy group would be certified here, one certificate per member key.
    const c = cert.certify(this.#x, j, pkj, w, mode, this.#random);
    this.sent.push({ j, pkj, w, cert: c });
    return c;
  }

  /**
   * A bearer proxy key (MUO section 2, the second approach of delegation by warrant): the original
   * derives the key pair from its own secret and hands the secret over. It stays in the original's
   * keyring. Certificate mode never calls this; scripts/mutate.mjs M05 does, to show test C catch it.
   */
  mintProxySecret(): bigint {
    const s = 1n + (hashToScalar('bearer-proxy', scalarBytes(this.#x), String(this.#keyring.length)) % (Q - 1n));
    this.#keyring.push(s);
    this.sent.push({ bearerPublic: gExp(s) });
    return s;
  }

  /**
   * The original's best attempt at a certificate-mode proxy signature in j's name on a fresh message,
   * with every secret it legitimately holds: its own x and anything in its keyring. It tries each key
   * twice: under a certificate naming j's registered key, and under one naming the key it signs with.
   */
  certAttempts(j: string, pkj: bigint, w: Warrant, message: string, mode: cert.CertMode): { label: string; ps: cert.CertProxySignature }[] {
    const out: { label: string; ps: cert.CertProxySignature }[] = [];
    for (const [i, sk] of [this.#x, ...this.#keyring].entries()) {
      const who = i === 0 ? 'her own secret x' : `secret ${i} from her keyring`;
      const mine = gExp(sk);
      const sig = sign(sk, cert.proxyPayload(this.y, message, mode), this.#random);
      out.push({ label: `signs with ${who}, under a certificate naming ${j}’s registered key`, ps: { j, warrant: w, pk: pkj, cert: cert.certify(this.#x, j, pkj, w, mode, this.#random), sig } });
      out.push({ label: `signs with ${who}, under a certificate she writes naming ${j} with the matching key`, ps: { j, warrant: w, pk: mine, cert: cert.certify(this.#x, j, mine, w, mode, this.#random), sig } });
    }
    return out;
  }

  /** Withdraw a certificate before it expires: a record signed with x, posted to the directory. */
  revoke(id: string, revokedOn: number): rev.RevocationRecord {
    const r = rev.revoke(this.#x, id, revokedOn, this.#random);
    this.sent.push(r);
    return r;
  }

  /** A standard signature (BPW tag 11, or untagged in naive mode). */
  standardSign(message: string, mode: cert.CertMode): Signature {
    return cert.standardSign(this.#x, message, mode, this.#random);
  }

  /** For invariant tests only: does `text` contain this signer's secret, in decimal or hex? */
  leaks(text: string): boolean {
    return text.includes(this.#x.toString(16)) || text.includes(this.#x.toString(10));
  }
}
