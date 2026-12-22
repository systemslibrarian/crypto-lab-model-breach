import type { StudentGame, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import fixtureText from '../../python/fixtures/candidate-search.json?raw';
import { aesl } from '../aesl.ts';
import { toHex } from '../bytes.ts';
import { decryptOracle, encryptToyHiAE } from '../hiae.ts';
import { deriveToyKey, TOY_AD, TOY_NONCE } from '../toykey.ts';
import {
  BATCH_LIMIT,
  BLOCK,
  BUDGET,
  CALL_LIMIT,
  ENCRYPT_LIMIT,
  EXERCISES,
  INFO_LIMIT,
  KEYSPACE,
  KEYSPACE_BITS,
  createCandidateChallenge,
  evaluateRecovery,
  explainRecovery,
  interceptedCiphertext,
  keystreamBlock,
  oracleUse,
  randomPlan,
  readSeed,
  type CandidateExercise,
  type CandidatePlan,
} from './candidate-search.ts';

/** Values from FIPS 197 Appendix B and from an independent Python script (see "computed_with"). */
const fixture = JSON.parse(fixtureText) as {
  fips197_rounds: { start: string; after_mix_columns: string }[];
  nonce: string;
  ad: string;
  keyspace: number;
  candidates: { seed: number; key: string; zero_block_ciphertext: string; zero_block_tag: string }[];
  message_32: { seed: number; plaintext: string; ciphertext: string; tag: string; tag_with_first_bit_flipped: string };
  game: {
    secret_seed: number;
    secret_message: string;
    intercepted: string;
    keystream_block: string;
    forgery_from_seed_4095: { ciphertext: string; tag: string; accepted: boolean };
    forgery_from_seed_2748: { message: string; ciphertext: string; tag: string; accepted: boolean };
  };
};

const bytes = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const plan = (exercise: CandidateExercise, seed = fixture.game.secret_seed): CandidatePlan =>
  ({ exercise, seed, message: bytes(fixture.game.secret_message) });

type Oracle = (name: string, ...args: unknown[]) => Promise<WireValue>;

/** Call a method as the runner does: one argument arrives as itself, several as a list. */
const oracleOf = (game: StudentGame<number>): Oracle => (name, ...args) =>
  game.oracles[name]!(args.length === 1 ? args[0] : args) as Promise<WireValue>;

const range = (start: number, end: number): number[] => Array.from({ length: end - start }, (_, i) => start + i);

/** The Python solution of exercise 1, line by line. Without `compare`, it is the control. */
async function knownPlaintext(game: StudentGame<number>, compare = true): Promise<number> {
  const oracle = oracleOf(game);
  const keyspace = ((await oracle('info')) as Record<string, number>).keyspace!;
  const [keystream] = (await oracle('encrypt', new Uint8Array(16))) as Uint8Array[];
  for (let start = 0; start < keyspace; start += 512) {
    const seeds = range(start, Math.min(start + 512, keyspace));
    const pairs = (await oracle('encrypt_candidates', seeds, new Uint8Array(16))) as Uint8Array[][];
    for (let i = 0; i < seeds.length; i += 1) {
      if (!compare || toHex(pairs[i]![0]!) === toHex(keystream!)) return seeds[i]!;
    }
  }
  return 0;
}

/** The Python solution of exercise 2. Without `ask`, every pair counts as rejected: the control. */
async function decryptionOracle(game: StudentGame<number>, ask = true): Promise<number> {
  const oracle = oracleOf(game);
  const keyspace = ((await oracle('info')) as Record<string, number>).keyspace!;
  for (let start = 0; start < keyspace; start += 512) {
    const seeds = range(start, Math.min(start + 512, keyspace));
    const forgeries = (await oracle('encrypt_candidates', seeds, new Uint8Array(16))) as Uint8Array[][];
    const accepted = ask ? (await oracle('decrypt', forgeries)) as boolean[] : forgeries.map(() => false);
    const index = accepted.indexOf(true);
    if (index >= 0) return seeds[index]!;
  }
  return 0;
}

async function play(game: StudentGame<number>, answer: number) {
  return game.finish(game.parseResult(answer));
}

describe('Model Breach Challenge: candidate search', () => {
  it('pins the keyspace, the limits and the values that info() discloses', async () => {
    expect(EXERCISES).toEqual(['known-plaintext', 'decryption-oracle']);
    expect([KEYSPACE_BITS, KEYSPACE, BLOCK, BUDGET, BATCH_LIMIT, CALL_LIMIT, INFO_LIMIT, ENCRYPT_LIMIT])
      .toEqual([12, 4096, 16, 8192, 512, 64, 8, 1]);
    expect(fixture.keyspace).toBe(KEYSPACE);
    // The budget is exactly one encryption with every candidate key and one check of each.
    expect(BUDGET).toBe(2 * KEYSPACE);

    const common = {
      keyspace: 4096,
      nonce: bytes(fixture.nonce),
      ad: bytes(fixture.ad),
      budget: 8192,
      batch_limit: 512,
      call_limit: 64,
    };
    const known = oracleOf(createCandidateChallenge('known-plaintext', { plan: plan('known-plaintext') }));
    expect(await known('info')).toEqual({ ...common, encrypt_limit: 1 });
    const decrypting = createCandidateChallenge('decryption-oracle', { plan: plan('decryption-oracle') });
    expect(await oracleOf(decrypting)('info')).toEqual({ ...common, intercepted: bytes(fixture.game.intercepted) });
    expect(Object.keys(decrypting.oracles).sort()).toEqual(['decrypt', 'encrypt_candidates', 'info']);
    expect(Object.keys(createCandidateChallenge('known-plaintext').oracles).sort())
      .toEqual(['encrypt', 'encrypt_candidates', 'info']);

    // info() is free, takes nothing and may be called INFO_LIMIT times.
    const game = createCandidateChallenge('decryption-oracle');
    for (let i = 0; i < INFO_LIMIT; i += 1) await game.oracles.info!([]);
    await expect(game.oracles.info!([])).rejects.toThrow('at most 8 calls to its public helper oracles');
    await expect(createCandidateChallenge('known-plaintext').oracles.info!('x'))
      .rejects.toThrow('Call oracle.info() with nothing between the parentheses.');
    await expect(createCandidateChallenge('known-plaintext').oracles.info!(null)).resolves.toBeTruthy();
  }, 60_000);

  it('reproduces the independent fixture with the lab functions', async () => {
    for (const round of fixture.fips197_rounds) expect(toHex(aesl(bytes(round.start)))).toBe(round.after_mix_columns);
    expect([toHex(TOY_NONCE), toHex(TOY_AD)]).toEqual([fixture.nonce, fixture.ad]);
    for (const candidate of fixture.candidates) {
      const key = deriveToyKey(candidate.seed);
      expect(toHex(key)).toBe(candidate.key);
      expect(toHex(keystreamBlock(key))).toBe(candidate.zero_block_ciphertext);
    }
    const m = fixture.message_32;
    const sealed = encryptToyHiAE(deriveToyKey(m.seed), TOY_NONCE, bytes(m.plaintext), TOY_AD);
    expect([toHex(sealed.ciphertext), toHex(sealed.tag)]).toEqual([m.ciphertext, m.tag]);
    expect(decryptOracle(deriveToyKey(m.seed), TOY_NONCE, bytes(m.ciphertext), TOY_AD, bytes(m.tag_with_first_bit_flipped)).valid).toBe(false);

    // The game's own methods give the same values.
    const g = fixture.game;
    expect(toHex(interceptedCiphertext(plan('decryption-oracle')))).toBe(g.intercepted);
    const known = oracleOf(createCandidateChallenge('known-plaintext', { plan: plan('known-plaintext') }));
    const [keystream, tag] = (await known('encrypt', new Uint8Array(16))) as Uint8Array[];
    expect([toHex(keystream!), toHex(tag!)]).toEqual([g.keystream_block, fixture.candidates[4]!.zero_block_tag]);
    const pairs = (await known('encrypt_candidates', fixture.candidates.map((c) => c.seed), new Uint8Array(16))) as Uint8Array[][];
    expect(pairs.map(([c, t]) => [toHex(c!), toHex(t!)]))
      .toEqual(fixture.candidates.map((c) => [c.zero_block_ciphertext, c.zero_block_tag]));
    // encrypt_candidates encrypts the message that it is given.
    const ones = g.forgery_from_seed_2748;
    const sealed2748 = (await known('encrypt_candidates', [2748], bytes(ones.message))) as Uint8Array[][];
    expect(sealed2748.map(([c, t]) => [toHex(c!), toHex(t!)])).toEqual([[ones.ciphertext, ones.tag]]);
    const decrypting = oracleOf(createCandidateChallenge('decryption-oracle', { plan: plan('decryption-oracle') }));
    const forgeries = [g.forgery_from_seed_4095, g.forgery_from_seed_2748].map((f) => [bytes(f.ciphertext), bytes(f.tag)]);
    expect(await decrypting('decrypt', forgeries)).toEqual([g.forgery_from_seed_4095.accepted, g.forgery_from_seed_2748.accepted]);
    expect([g.forgery_from_seed_4095.accepted, g.forgery_from_seed_2748.accepted]).toEqual([false, true]);
  }, 60_000);

  it('is won by the solutions in fresh games and never by their controls', async () => {
    for (let i = 0; i < 3; i += 1) {
      const known = createCandidateChallenge('known-plaintext');
      expect((await play(known, await knownPlaintext(known))).won).toBe(true);
      const decrypting = createCandidateChallenge('decryption-oracle');
      expect((await play(decrypting, await decryptionOracle(decrypting))).won).toBe(true);
    }
    // The controls answer seed 0, so a secret seed other than 0 makes them lose for certain.
    const known = createCandidateChallenge('known-plaintext', { plan: plan('known-plaintext', 1234) });
    expect((await play(known, await knownPlaintext(known, false))).title).toBe('Wrong seed');
    const decrypting = createCandidateChallenge('decryption-oracle', { plan: plan('decryption-oracle', 4095) });
    expect((await play(decrypting, await decryptionOracle(decrypting, false))).title).toBe('Wrong seed');
    // The last seed costs the whole budget and still fits.
    const last = createCandidateChallenge('decryption-oracle', { plan: plan('decryption-oracle', 4095) });
    expect(await decryptionOracle(last)).toBe(4095);
  }, 120_000);

  it('draws a new secret seed and a new secret message in every game', async () => {
    const plans = Array.from({ length: 300 }, () => randomPlan('decryption-oracle'));
    const seeds = new Set(plans.map((p) => p.seed));
    expect(seeds.size).toBeGreaterThan(250);
    expect(plans.every((p) => Number.isInteger(p.seed) && p.seed >= 0 && p.seed < KEYSPACE)).toBe(true);
    expect(plans.some((p) => p.seed >= 2048)).toBe(true);
    expect(plans.some((p) => p.seed < 2048)).toBe(true);
    expect(new Set(plans.map((p) => toHex(p.message))).size).toBe(300);
    expect(plans.every((p) => p.message.length === BLOCK)).toBe(true);

    // Two fresh games hand out different intercepted ciphertexts and keystream blocks.
    const read = async (exercise: CandidateExercise) => {
      const oracle = oracleOf(createCandidateChallenge(exercise));
      return exercise === 'known-plaintext'
        ? toHex(((await oracle('encrypt', new Uint8Array(16))) as Uint8Array[])[0]!)
        : toHex(((await oracle('info')) as Record<string, Uint8Array>).intercepted!);
    };
    for (const exercise of EXERCISES) {
      const seen = new Set(await Promise.all(Array.from({ length: 8 }, () => read(exercise))));
      expect(seen.size).toBe(8);
    }
  }, 60_000);

  it('is won only when the returned seed reproduces the secret keystream block', async () => {
    const right = evaluateRecovery(2748, 2748);
    expect(right).toMatchObject({ reproduces: true, won: true });
    expect(toHex(right.returnedKeystream)).toBe(fixture.game.keystream_block);
    const wrong = evaluateRecovery(4095, 2748);
    expect(wrong).toMatchObject({ reproduces: false, won: false });
    expect(toHex(wrong.returnedKeystream)).toBe(fixture.candidates[5]!.zero_block_ciphertext);
    expect(toHex(wrong.secretKeystream)).toBe(fixture.game.keystream_block);

    for (const exercise of EXERCISES) {
      expect((await play(createCandidateChallenge(exercise, { plan: plan(exercise) }), 2748)).won).toBe(true);
      expect((await play(createCandidateChallenge(exercise, { plan: plan(exercise) }), 2747)).won).toBe(false);
      expect((await play(createCandidateChallenge(exercise, { plan: plan(exercise, 0) }), 0)).won).toBe(true);
      expect((await play(createCandidateChallenge(exercise, { plan: plan(exercise, 4095) }), 4095)).won).toBe(true);
    }
  }, 60_000);

  it('explains every result in plain words', () => {
    const none = { encryptions: 0, candidates: 0, checks: 0, accepted: 0 };
    const k = plan('known-plaintext');
    expect(explainRecovery(evaluateRecovery(2748, 2748), 2748, k, { ...none, encryptions: 1, candidates: 4096 })).toEqual({
      title: 'Seed recovered',
      detail: `Seed 2748 (0xabc) makes a key whose keystream block, ${fixture.game.keystream_block}, equals the secret key's block. Your program made 1 encryption query and sent 4,096 candidate seeds to encrypt_candidates. One known plaintext gave you a test for every candidate.`,
    });
    expect(explainRecovery(evaluateRecovery(1, 2748), 1, k, none)).toEqual({
      title: 'Wrong seed',
      detail: `Your seed, 1 (0x001), makes a key whose keystream block is ${fixture.candidates[1]!.zero_block_ciphertext}. The secret key's block was ${fixture.game.keystream_block}, from seed 2748 (0xabc). Your program made 0 encryption queries and sent 0 candidate seeds to encrypt_candidates. Compare each candidate with something that only the right key can reproduce.`,
    });
    const d = plan('decryption-oracle');
    expect(explainRecovery(evaluateRecovery(2748, 2748), 2748, d, { ...none, candidates: 1, checks: 1, accepted: 1 })).toEqual({
      title: 'Seed recovered',
      detail: `Seed 2748 (0xabc) makes a key whose keystream block, ${fixture.game.keystream_block}, equals the secret key's block. Your program sent 1 candidate seed to encrypt_candidates and 1 pair to the decryption oracle, which accepted 1. Without any known plaintext, the decryption oracle gave you the test.`,
    });
    // A win without any query to the oracle that holds the secret key is named a lucky guess, in both exercises.
    expect(explainRecovery(evaluateRecovery(2748, 2748), 2748, k, { ...none, candidates: 3 }).detail).toBe(
      `Seed 2748 (0xabc) makes a key whose keystream block, ${fixture.game.keystream_block}, equals the secret key's block. Your program made 0 encryption queries and sent 3 candidate seeds to encrypt_candidates. Without the encryption query there is no test, so this win was a lucky guess. A guess wins 1 game in 4,096.`);
    expect(explainRecovery(evaluateRecovery(2748, 2748), 2748, d, { ...none, candidates: 3 }).detail).toBe(
      `Seed 2748 (0xabc) makes a key whose keystream block, ${fixture.game.keystream_block}, equals the secret key's block. Your program sent 3 candidate seeds to encrypt_candidates and 0 pairs to the decryption oracle, which accepted 0. Without a decryption query there is no test, so this win was a lucky guess. A guess wins 1 game in 4,096.`);
    // Pairs that were all rejected still tested candidates: such a win is not called a guess.
    expect(explainRecovery(evaluateRecovery(2748, 2748), 2748, d, { ...none, candidates: 4095, checks: 4095 }).detail)
      .toMatch(/which accepted 0\. Without any known plaintext, the decryption oracle gave you the test\.$/);
    expect(explainRecovery(evaluateRecovery(0, 2748), 0, d, { ...none, candidates: 512, checks: 512 })).toEqual({
      title: 'Wrong seed',
      detail: `Your seed, 0 (0x000), makes a key whose keystream block is ${fixture.candidates[0]!.zero_block_ciphertext}. The secret key's block was ${fixture.game.keystream_block}, from seed 2748 (0xabc). Your program sent 512 candidate seeds to encrypt_candidates and 512 pairs to the decryption oracle, which accepted 0. With only the intercepted ciphertext, every candidate is equally possible, and a guess wins 1 game in 4,096.`,
    });
  }, 60_000);

  it('refuses wrong answers, wrong arguments and broken limits', async () => {
    const shape = 'recover(oracle) must return the secret seed as a whole number (int) from 0 to 4,095.';
    expect(() => readSeed(true)).toThrow(`${shape} You returned True.`);
    expect(() => readSeed(new Uint8Array(2))).toThrow(`${shape} You returned bytes.`);
    expect(() => readSeed('12')).toThrow(`${shape} You returned text: use int(...) to turn it into a number.`);
    for (const raw of [1.5, [1], { seed: 1 }, null, Number.NaN]) expect(() => readSeed(raw)).toThrow(shape);
    expect(() => readSeed(4096)).toThrow('Your seed, 4096, is outside the disclosed keyspace, 0 to 4,095.');
    expect(() => readSeed(-1)).toThrow('Your seed, -1, is outside the disclosed keyspace, 0 to 4,095.');
    expect([readSeed(0), readSeed(4095), readSeed(7.0)]).toEqual([0, 4095, 7]);

    const refuse = async (exercise: CandidateExercise, name: string, args: unknown[], says: string) => {
      const game = createCandidateChallenge(exercise);
      await expect(oracleOf(game)(name, ...args)).rejects.toThrow(says);
      // The first broken rule ends the game, even if the program goes on.
      await expect(game.oracles.info!([])).rejects.toThrow('This game has ended');
    };
    const message = new Uint8Array(16);
    await refuse('known-plaintext', 'encrypt', [new Uint8Array(15)], 'oracle.encrypt: the message must be exactly 16 bytes (one block), but you sent 15.');
    await refuse('known-plaintext', 'encrypt', [[0, 1]], 'oracle.encrypt: the message must be bytes, exactly 16 bytes (one block), for example bytes(16).');
    await refuse('known-plaintext', 'encrypt_candidates', [[0, 1, 2]], 'oracle.encrypt_candidates takes a list of seeds and then a message, for example oracle.encrypt_candidates([0, 1, 2], bytes(16)).');
    await refuse('known-plaintext', 'encrypt_candidates', [[0, 1]], 'oracle.encrypt_candidates: the seeds must be a list of whole numbers');
    await refuse('known-plaintext', 'encrypt_candidates', [range(0, 513), message], 'oracle.encrypt_candidates takes 1 to 512 seeds in one call, but you sent 513.');
    await refuse('known-plaintext', 'encrypt_candidates', [[], message], 'oracle.encrypt_candidates takes 1 to 512 seeds in one call, but you sent 0.');
    await refuse('known-plaintext', 'encrypt_candidates', [[0, 4096], message], 'oracle.encrypt_candidates: seed 1 in your list is not a whole number from 0 to 4,095.');
    await refuse('known-plaintext', 'encrypt_candidates', [[-1], message], 'seed 0 in your list is not a whole number');
    await refuse('known-plaintext', 'encrypt_candidates', [[true], message], 'seed 0 in your list is not a whole number');
    await refuse('known-plaintext', 'encrypt_candidates', [[0.5], message], 'seed 0 in your list is not a whole number');
    await refuse('decryption-oracle', 'encrypt_candidates', [7, message], 'oracle.encrypt_candidates: the seeds must be a list of whole numbers, for example [0, 1, 2].');
    await refuse('decryption-oracle', 'encrypt_candidates', [[0], new Uint8Array(17)], 'oracle.encrypt_candidates: the message must be exactly 16 bytes (one block), but you sent 17.');
    await refuse('decryption-oracle', 'decrypt', [message, message], 'oracle.decrypt: pair 0 must be [ciphertext, tag]: two values of 16 bytes each.');
    await refuse('decryption-oracle', 'decrypt', [[[message, new Uint8Array(15)]]], 'oracle.decrypt: pair 0 must be [ciphertext, tag]');
    await refuse('decryption-oracle', 'decrypt', [[[new Uint8Array(17), message]]], 'oracle.decrypt: pair 0 must be [ciphertext, tag]');
    await refuse('decryption-oracle', 'decrypt', [[[message, message, message]]], 'oracle.decrypt: pair 0 must be [ciphertext, tag]');
    await refuse('decryption-oracle', 'decrypt', ['pairs'], 'oracle.decrypt takes one list of [ciphertext, tag] pairs, for example oracle.decrypt([[c, t]]).');
    await refuse('decryption-oracle', 'decrypt', [Array.from({ length: 513 }, () => [message, message])], 'oracle.decrypt takes 1 to 512 pairs in one call, but you sent 513.');

    // One encryption per game.
    const once = oracleOf(createCandidateChallenge('known-plaintext'));
    await once('encrypt', message);
    await expect(once('encrypt', message)).rejects.toThrow('The encryption oracle answers one message per game. A second message under the same nonce would reuse it.');

    // The budget counts every seed and every pair, and stops the call that goes over it.
    const budget = oracleOf(createCandidateChallenge('decryption-oracle'));
    for (let i = 0; i < 16; i += 1) await budget('encrypt_candidates', range(0, 512), message);
    await expect(budget('decrypt', [[message, message]])).rejects.toThrow('Over budget: this game allows 8192 queries in total, and this call to oracle.decrypt with 1 input brings your total to 8193.');
    // Every pair counts too, and the budget is checked before the rules of the call, in the page and in the kit.
    const pairsBudget = oracleOf(createCandidateChallenge('decryption-oracle'));
    for (let i = 0; i < 16; i += 1) await pairsBudget('decrypt', Array.from({ length: 512 }, () => [message, message]));
    await expect(pairsBudget('decrypt', Array.from({ length: 513 }, () => [message, message, message])))
      .rejects.toThrow('this call to oracle.decrypt with 513 inputs brings your total to 8705.');
    const encryptBudget = createCandidateChallenge('known-plaintext');
    for (let i = 0; i < 16; i += 1) await oracleOf(encryptBudget)('encrypt_candidates', range(0, 512), message);
    await expect(oracleOf(encryptBudget)('encrypt', message)).rejects.toThrow('this call to oracle.encrypt with 1 input brings your total to 8193.');

    // At most CALL_LIMIT calls of the counted methods, however small.
    for (const exercise of EXERCISES) {
      const calls = oracleOf(createCandidateChallenge(exercise));
      for (let i = 0; i < 64; i += 1) await calls('encrypt_candidates', [i], message);
      await expect(calls('encrypt_candidates', [0], message)).rejects.toThrow('This game allows at most 64 calls of its counted oracle methods. Put up to 512 items into one call.');
    }
    const mixed = oracleOf(createCandidateChallenge('decryption-oracle'));
    for (let i = 0; i < 64; i += 1) await mixed('decrypt', [[message, message]]);
    await expect(mixed('decrypt', [[message, message]])).rejects.toThrow('at most 64 calls');
    const first = oracleOf(createCandidateChallenge('known-plaintext'));
    for (let i = 0; i < 63; i += 1) await first('encrypt_candidates', [i], message);
    await first('encrypt', message);
    await expect(first('encrypt_candidates', [0], message)).rejects.toThrow('at most 64 calls');
  }, 120_000);

  it('keeps a post-game record of what the program asked and returned', async () => {
    const game = createCandidateChallenge('decryption-oracle', { plan: plan('decryption-oracle') });
    const oracle = oracleOf(game);
    const forgeries = (await oracle('encrypt_candidates', [2747, 2748, 2749], new Uint8Array(16))) as Uint8Array[][];
    expect(await oracle('decrypt', forgeries)).toEqual([false, true, false]);
    const outcome = await play(game, 2748);
    expect(outcome.won).toBe(true);
    expect(outcome.record).toEqual({
      exercise: 'decryption-oracle',
      keyspace: 4096,
      secret_seed: 2748,
      returned_seed: 2748,
      secret_keystream_block: fixture.game.keystream_block,
      returned_keystream_block: fixture.game.keystream_block,
      reproduces_keystream: true,
      encryption_queries: 0,
      candidate_seeds_sent: 3,
      decryption_checks: 3,
      accepted_forgeries: 1,
      intercepted: fixture.game.intercepted,
    });
    expect(outcome.queries.map((q) => q.method)).toEqual(['encrypt_candidates', 'decrypt']);

    const known = createCandidateChallenge('known-plaintext', { plan: plan('known-plaintext') });
    await oracleOf(known)('info');
    await oracleOf(known)('encrypt', new Uint8Array(16));
    const lost = await play(known, 5);
    expect(lost.won).toBe(false);
    expect(lost.record).toMatchObject({ exercise: 'known-plaintext', secret_seed: 2748, returned_seed: 5, encryption_queries: 1, candidate_seeds_sent: 0, reproduces_keystream: false });
    expect(lost.record).not.toHaveProperty('intercepted');
    expect(lost.queries.map((q) => q.method)).toEqual(['info (public)', 'encrypt']);
    expect(oracleUse([])).toEqual({ encryptions: 0, candidates: 0, checks: 0, accepted: 0 });
  }, 60_000);

  it('measures what each test costs: one encryption checks every candidate, one decryption query checks one', async () => {
    // Long statistics live here, in a test that owns no deliberate mistake.
    const key = deriveToyKey(fixture.game.secret_seed);
    const observed = toHex(keystreamBlock(key));
    let matches = 0;
    let accepted = 0;
    const tested = new Set<string>();
    for (let seed = 0; seed < KEYSPACE; seed += 1) {
      const candidate = keystreamBlock(deriveToyKey(seed));
      tested.add(toHex(candidate));
      if (toHex(candidate) === observed) matches += 1;
      const forged = encryptToyHiAE(deriveToyKey(seed), TOY_NONCE, new Uint8Array(16), TOY_AD);
      if (decryptOracle(key, TOY_NONCE, forged.ciphertext, TOY_AD, forged.tag).valid) accepted += 1;
    }
    expect([matches, accepted, tested.size]).toEqual([1, 1, KEYSPACE]);
    // Without a test: every candidate turns the intercepted ciphertext into some 16-byte plaintext.
    const intercepted = interceptedCiphertext(plan('decryption-oracle'));
    expect(intercepted.length).toBe(16);
  }, 120_000);
});
