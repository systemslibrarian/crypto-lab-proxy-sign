import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const SCHNORR = '10.1007/BF00196725';
const RFC5114 = '10.17487/RFC5114';
const MUO = '10.1145/238168.238185';
const WBZD = '10.1007/978-3-540-24691-6_23';
const BPW = '10.1007/s00145-010-9082-x';
const RFC5280 = '10.17487/RFC5280';
const RFC3161 = '10.17487/RFC3161';
const ACDMT = '10.1007/11555827_10';
const ADM = '10.1007/978-3-540-30598-9_12';
const KR = 'https://eprint.iacr.org/1998/010';
const JMSW = '10.1007/3-540-45760-7_17';
const SBZ = '10.1007/3-540-45861-1_22';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [SCHNORR]: 'Schnorr (J. Cryptology 1991)',
  [RFC5114]: 'RFC 5114 (2008)',
  [MUO]: 'Mambo, Usuda and Okamoto (ACM CCS 1996)',
  [WBZD]: 'Wang, Bao, Zhou and Deng (ICISC 2003)',
  [BPW]: 'Boldyreva, Palacio and Warinschi (J. Cryptology 2012)',
  [RFC5280]: 'RFC 5280 (2008)',
  [RFC3161]: 'RFC 3161 (2001)',
  [ACDMT]: 'Ateniese, Chou, de Medeiros and Tsudik (ESORICS 2005)',
  [ADM]: 'Ateniese and de Medeiros (SCN 2004)',
  [KR]: 'Krawczyk and Rabin (ePrint 1998/010)',
  [JMSW]: 'Johnson, Molnar, Song and Wagner (CT-RSA 2002)',
  [SBZ]: 'Steinfeld, Bull and Zheng (ICISC 2001)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-schnorr': [
    { paper: SCHNORR, why: 'The signature every scheme here is built on: commit to g^r, hash the commitment with the message, answer with r + e·x mod q. Section 2 also notes it works in any group where discrete logarithms are hard.' },
    { paper: RFC5114, why: 'The group: section 2.3 gives the 2048-bit prime p, the 256-bit prime q dividing p − 1 and a generator of order q; Appendix A.3 gives the key pairs and shared secret the unit tests reproduce.' },
  ],
  'panel-muo': [
    { paper: MUO, why: 'Section 3.1, the Basic Protocol: σ = s + k·K from the original’s secret s, checked by the proxy with congruence (1), g^σ = v·K^K, and verified under v′ = v·K^K. Section 2 classifies full delegation, partial delegation and delegation by warrant.' },
  ],
  'panel-flaw': [
    { paper: MUO, why: 'Section 2, condition (i): besides the original signer, only the designated proxy can create a proxy signature — the paper itself leaves the original able to sign as the proxy.' },
    { paper: WBZD, why: 'Section 3.1 reviews the Schnorr-based Lee–Kim–Kim scheme, with a signed warrant and the proxy’s own key, and gives the original signer’s forgery this exhibit runs: rA = yB^-1·g^c.' },
  ],
  'panel-cert': [
    { paper: BPW, why: 'Section 4, Construction 4.1: delegation by certificate with the tags 11, 00 and 01 and the designator’s key inside the proxy signature, and the naive version’s two attacks this exhibit shows broken. Theorem 4.2: secure whenever the underlying signature is.' },
    { paper: RFC5280, why: 'Section 3.3: a certificate revocation list is signed by its issuer and may be passed on through untrusted servers, each revoked certificate named by its serial number; section 5.1.2.6 gives each entry the date the revocation occurred. The revocation records here follow that shape, with a hash of the certificate in place of a serial number.' },
    { paper: RFC3161, why: 'Section 1: a time-stamp shows that a datum existed before a given time, which can show that a signature was applied before its certificate was revoked — the check that stops the backdating shown here.' },
  ],
  'panel-props': [
    { paper: BPW, why: 'Section 3.2, Definition 3.2: the security notion the table’s rows are measured against — a proxy signature on behalf of an original signer who never designated that proxy for that message is a forgery.' },
    { paper: MUO, why: 'Section 2 lists the original conditions: unforgeability, verifiability, distinguishability, identifiability and undeniability.' },
    { paper: WBZD, why: 'Section 1 restates them as requirements R1 to R5, strong unforgeability and prevention of misuse included, and shows four schemes of the time miss them.' },
  ],
  'panel-sanitize': [
    { paper: ACDMT, why: 'Section 3 defines immutability, privacy, accountability and weak and strong transparency; section 4.2 is the construction this exhibit runs, a chameleon hash on each mutable block; section 4.3 explains why the Krawczyk–Rabin hash exposes the sanitizer’s key.' },
    { paper: ADM, why: 'Section 4: the twin Nyberg–Rueppel chameleon hash this exhibit uses, r − (y^e·g^s mod p) mod q, and its collision algorithm, which never reveals the trapdoor.' },
    { paper: KR, why: 'Chameleon hashing introduced: g^m·y^r, whose trapdoor holder finds collisions — and whose collisions give away the trapdoor, as the last panel of this exhibit computes.' },
    { paper: JMSW, why: 'Redactable signatures, described here but not computed: anyone may delete parts of a signed message and still present a valid signature, with a construction from a tree of hashes.' },
    { paper: SBZ, why: 'Content extraction signatures, described here but not computed: the owner of a signed document reveals only chosen parts to a verifier, with commitments to each part signed together.' },
  ],
  challenge: [
    { paper: MUO, why: 'The first exercise: the original signer recomputes the proxy key it issued.' },
    { paper: WBZD, why: 'The second exercise: the original signer cancels the proxy’s own key in the verification key with a chosen commitment.' },
    { paper: BPW, why: 'The last two exercises: the naive certificate scheme, where an ordinary signature passes as a proxy signature, and the tagged construction of their section 4, where it does not.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-schnorr': 'Plain Schnorr',
  'panel-muo': 'Partial delegation',
  'panel-flaw': 'The flaw',
  'panel-cert': 'Delegation by certificate',
  'panel-props': 'The properties',
  'panel-sanitize': 'Sanitizable signatures',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
