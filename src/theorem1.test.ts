import { describe, expect, it } from 'vitest';
import { SBOX } from './aesl';
import * as ddtHelpers from './theorem1';

const { sboxDiffCandidates } = ddtHelpers;

describe('S-box differential distribution table', () => {
  it('sboxDiffCandidates returns exactly the x with S(x)⊕S(x⊕δin)=δout', () => {
    for (let trial = 0; trial < 30; trial++) {
      const din = 1 + Math.floor(Math.random() * 255);
      const dout = Math.floor(Math.random() * 256);
      const got = new Set(sboxDiffCandidates(din, dout));

      // Independent brute-force reference over the AES S-box.
      const ref = new Set<number>();
      for (let x = 0; x < 256; x++) {
        if ((SBOX[x] ^ SBOX[x ^ din]) === dout) ref.add(x);
      }
      expect(got).toEqual(ref);
      // Differentials over the AES S-box always have even-sized solution sets.
      expect(got.size % 2).toBe(0);
    }
  });

  it('zero input difference yields no candidates', () => {
    expect(sboxDiffCandidates(0, 0)).toEqual([]);
  });
});

describe('the DDT helper does not claim unknown-state recovery', () => {
  it('exports only the local S-box candidate operations used by the lesson', () => {
    expect(Object.keys(ddtHelpers).sort()).toEqual([
      'activeSboxConstraints',
      'sboxDiffCandidates',
    ]);
    expect(ddtHelpers).not.toHaveProperty('theorem1StateRecovery');
    expect(ddtHelpers).not.toHaveProperty('theorem1StateRecoveryWithTrace');
  });
});
