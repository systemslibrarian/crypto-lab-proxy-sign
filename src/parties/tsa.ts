/**
 * A time-stamp authority (RFC 3161 section 1): a third party that signs a hash of what it is shown
 * together with its own clock's date. It never sees a secret of anyone else's, and it writes the
 * date it reads, not the date the requester asks for.
 */
import * as rev from '../proxy/revocation';
import { gExp, scalarFrom } from '../group/group';
import { DEFAULT_BYTES, type RandomBytes } from '../rng';

export class TimeStampAuthority {
  readonly y: bigint;
  readonly #x: bigint;
  readonly #random: RandomBytes;

  constructor(random: RandomBytes = DEFAULT_BYTES) {
    this.#random = random;
    this.#x = scalarFrom(random(64));
    this.y = gExp(this.#x);
  }

  /** Stamp a message imprint with the authority's own date. */
  stamp(digest: Uint8Array, clock: number): rev.TimeStamp {
    return rev.timeStamp(this.#x, digest, clock, this.#random);
  }
}
