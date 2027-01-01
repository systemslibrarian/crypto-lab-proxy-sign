import { Q } from '../group/group';

/** enc(K): a group element used as an exponent is the integer K reduced mod q. */
export const encodeElementScalar = (K: bigint): bigint => K % Q;
