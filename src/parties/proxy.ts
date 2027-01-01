/**
 * The proxy signer: its own key pair (used in the LKK and certificate schemes), and whatever the
 * original signer delegated. It never receives the original's secret x.
 */
import * as muo from '../proxy/muo';
import * as lkk from '../proxy/lkk';
import * as cert from '../proxy/cert';
import * as rev from '../proxy/revocation';
import { gExp, scalarFrom } from '../group/group';
import { sign, type Signature } from '../group/schnorr';
import type { Warrant } from '../proxy/warrant';
import type { Verdict } from '../group/checks';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export class ProxySigner {
  readonly name: string;
  readonly y: bigint;
  readonly #x: bigint;
  #muo?: muo.MuoProxy;
  #lkk?: { d: lkk.LkkDelegation; xP: bigint };
  #cert?: { pki: bigint; w: Warrant; cert: Signature };
  readonly #random: RandomBytes;
  readonly sent: unknown[] = [];

  private constructor(name: string, secret: bigint, random: RandomBytes) {
    this.name = name;
    this.#x = secret;
    this.y = gExp(secret);
    this.#random = random;
  }

  /** A proxy with a fresh key pair of its own. */
  static create(name: string, random: RandomBytes = DEFAULT_BYTES): ProxySigner {
    return new ProxySigner(name, scalarFrom(random(64)), random);
  }

  /** A bearer proxy: it signs with a secret someone else generated. */
  static fromSecret(name: string, secret: bigint, random: RandomBytes = DEFAULT_BYTES): ProxySigner {
    return new ProxySigner(name, secret, random);
  }

  /** The only thing it publishes about its key. */
  publicKey(): bigint {
    this.sent.push({ name: this.name, y: this.y });
    return this.y;
  }

  /** MUO Step 3: accept (σ, K) only if congruence (1) holds. */
  muoAccept(yA: bigint, p: muo.MuoProxy): Verdict {
    const v = muo.checkProxy(yA, p);
    if (v.ok) this.#muo = p;
    return v;
  }
  muoSign(message: string): muo.MuoSignature {
    if (!this.#muo) throw new Error('No accepted MUO proxy.');
    return muo.proxySign(this.#muo.sigma, this.#muo.K, message, this.#random);
  }

  /** LKK: accept a signed warrant and form xP = sA + xB. */
  lkkAccept(yA: bigint, d: lkk.LkkDelegation): Verdict {
    const v = lkk.checkDelegation(yA, d);
    if (v.ok) this.#lkk = { d, xP: lkk.proxySecret(d.sA, this.#x) };
    return v;
  }
  lkkSign(message: string): lkk.LkkSignature {
    if (!this.#lkk) throw new Error('No accepted LKK warrant.');
    return lkk.proxySign(this.#lkk.xP, this.#lkk.d, message, this.#random);
  }

  /** Certificate mode: keep the certificate; sign later with its OWN key. */
  certAccept(pki: bigint, w: Warrant, c: Signature, mode: cert.CertMode): Verdict {
    const v = cert.verifyCertOnly(pki, this.name, this.y, w, c, mode);
    if (v.ok) this.#cert = { pki, w, cert: c };
    return v;
  }
  certSign(message: string, mode: cert.CertMode): cert.CertProxySignature | null {
    if (!this.#cert) throw new Error('No accepted certificate.');
    return cert.proxySign(this.#x, this.#cert.pki, this.name, this.y, this.#cert.w, this.#cert.cert, message, mode, this.#random);
  }

  /**
   * A dated proxy signature: the date is whatever the proxy writes. Nothing stops a proxy that has
   * been revoked from writing an earlier one; only a trusted time-stamp can contradict it.
   */
  certSignDated(message: string, claimedOn: number): rev.DatedProxySignature | null {
    if (!this.#cert) throw new Error('No accepted certificate.');
    if (!message.startsWith(this.#cert.w.prefix)) return null;
    const sig = sign(this.#x, rev.datedPayload(this.#cert.pki, message, claimedOn), this.#random);
    return { j: this.name, warrant: this.#cert.w, pk: this.y, cert: this.#cert.cert, sig, claimedOn };
  }

  /** A raw proxy-signing step with its own key, ignoring ω: what a proxy that disregards ⊥, or a thief with this key, would do. */
  signProxyPayload(pki: bigint, message: string, mode: cert.CertMode): Signature {
    return sign(this.#x, cert.proxyPayload(pki, message, mode), this.#random);
  }

  /** The proxy's ordinary (standard) signature on its own documents. */
  standardSign(message: string, mode: cert.CertMode): Signature {
    return cert.standardSign(this.#x, message, mode, this.#random);
  }

  /** For invariant tests only. */
  leaks(text: string): boolean {
    return text.includes(this.#x.toString(16)) || text.includes(this.#x.toString(10));
  }
}
