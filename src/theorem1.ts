import { mixColumnsInv, shiftRows, SBOX } from './aesl';

export function sboxDiffCandidates(deltaIn: number, deltaOut: number): number[] {
  if (deltaIn === 0) {
    return [];
  }

  const out: number[] = [];
  for (let x = 0; x < 256; x += 1) {
    const lhs = SBOX[x] ^ SBOX[x ^ deltaIn];
    if (lhs === deltaOut) {
      out.push(x);
    }
  }
  return out;
}

/** One active S-box's differential constraint: the input/output difference it
 *  must satisfy and the S-box inputs that actually do. This supports the local
 *  DDT consistency illustration only; it does not implement Theorem 1 state
 *  recovery from the cited papers. */
export interface SboxConstraint {
  /** Byte position after ShiftRows. */
  index: number;
  deltaIn: number;
  deltaOut: number;
  /** Every x with S(x) ⊕ S(x ⊕ δin) = δout — 0, 2 or 4 of them. */
  candidates: number[];
}

/**
 * The per-S-box constraints an (α, β) differential across one AESL call imposes.
 * This is the first half of the enumeration: push α through ShiftRows, pull β
 * back through the inverse MixColumns, and solve each active S-box from the DDT.
 */
export function activeSboxConstraints(alpha: Uint8Array, beta: Uint8Array): SboxConstraint[] {
  const alphaSR = shiftRows(alpha);
  const betaPreMC = mixColumnsInv(beta);
  const activeIndices = Array.from(alphaSR.entries())
    .filter(([, v]) => v !== 0)
    .map(([idx]) => idx);

  return activeIndices.map((idx) => ({
    index: idx,
    deltaIn: alphaSR[idx],
    deltaOut: betaPreMC[idx],
    candidates: sboxDiffCandidates(alphaSR[idx], betaPreMC[idx]),
  }));
}
