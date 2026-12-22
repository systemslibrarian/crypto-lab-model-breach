/**
 * Challenge game: recover the secret seed of the lab's four-block teaching cipher by trying
 * every candidate key, first with one known plaintext and no decryption oracle, then with a
 * decryption oracle and no known plaintext.
 *
 * Every game draws a new secret seed from the lab's disclosed 2^12 toy keyspace and makes the
 * key with the lab's own `deriveToyKey`. Every encryption is the lab's `encryptToyHiAE` and every
 * decryption check is the lab's `decryptOracle`, under the page's own TOY_NONCE and TOY_AD.
 * The answer is judged by the lab's functions too: the key made from the returned seed must
 * produce the secret key's keystream block. Nothing here re-implements the cipher.
 * This is a game about the custom toy cipher only, not about full HiAE.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type KitLogEntry,
  type KitMethod,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { equalBytes } from '../bytes.ts';
import { decryptOracle, encryptToyHiAE } from '../hiae.ts';
import { deriveToyKey, seedSpaceFor, TOY_AD, TOY_NONCE } from '../toykey.ts';

export type CandidateExercise = 'known-plaintext' | 'decryption-oracle';
export const EXERCISES: readonly CandidateExercise[] = ['known-plaintext', 'decryption-oracle'];

/** The disclosed keyspace: seeds 0 to 4,095, one of the widths the page itself offers. */
export const KEYSPACE_BITS = 12;
export const KEYSPACE = seedSpaceFor(KEYSPACE_BITS);
/** Every message, ciphertext and tag in this game is one 16-byte block. */
export const BLOCK = 16;
/** Counted inputs in one game: one encryption with every candidate key and one check of each. */
export const BUDGET = 8192;
/** Seeds or pairs in one call. */
export const BATCH_LIMIT = 512;
/** Calls of the counted methods in one game. The shared runner itself stops at 1,024 requests. */
export const CALL_LIMIT = 64;
/** Free calls of info() in one game. */
export const INFO_LIMIT = 8;
/** The encryption oracle answers one message per game: the nonce is used once. */
export const ENCRYPT_LIMIT = 1;

/** Text for numbers, as the page prints them: 4,095. */
const count = (n: number): string => n.toLocaleString('en-US');
const seedText = (seed: number): string => `${seed} (0x${seed.toString(16).padStart(3, '0')})`;

/** The random choices of one game. */
export interface CandidatePlan {
  readonly exercise: CandidateExercise;
  /** The secret seed, 0 to 4,095. */
  readonly seed: number;
  /** The secret 16-byte message whose ciphertext the decryption-oracle exercise hands out. */
  readonly message: Uint8Array;
}

/** A whole number from 0 to KEYSPACE - 1, every value equally likely (65,536 is a multiple of 4,096). */
function randomSeed(): number {
  return globalThis.crypto.getRandomValues(new Uint16Array(1))[0]! % KEYSPACE;
}

export function randomPlan(exercise: CandidateExercise): CandidatePlan {
  return { exercise, seed: randomSeed(), message: globalThis.crypto.getRandomValues(new Uint8Array(BLOCK)) };
}

/** The first keystream block of a key: the lab's ciphertext of one zero block. */
export function keystreamBlock(key: Uint8Array): Uint8Array {
  return encryptToyHiAE(key, new Uint8Array(TOY_NONCE), new Uint8Array(BLOCK), new Uint8Array(TOY_AD)).ciphertext;
}

/** The ciphertext and tag that one key sends for one message. */
function seal(key: Uint8Array, message: Uint8Array): Uint8Array[] {
  const out = encryptToyHiAE(key, new Uint8Array(TOY_NONCE), message, new Uint8Array(TOY_AD));
  return [out.ciphertext, out.tag];
}

/** The ciphertext that the decryption-oracle exercise hands out: the secret message under the secret key. */
export function interceptedCiphertext(plan: CandidatePlan): Uint8Array {
  return seal(deriveToyKey(plan.seed), plan.message)[0]!;
}

export interface RecoveryEvaluation {
  /** The key made from the returned seed produces the secret key's keystream block. */
  readonly reproduces: boolean;
  readonly won: boolean;
  readonly returnedKeystream: Uint8Array;
  readonly secretKeystream: Uint8Array;
}

/** The win rule, judged with the lab's own key derivation and encryption. */
export function evaluateRecovery(seed: number, secretSeed: number): RecoveryEvaluation {
  const returnedKeystream = keystreamBlock(deriveToyKey(seed));
  const secretKeystream = keystreamBlock(deriveToyKey(secretSeed));
  const reproduces = equalBytes(returnedKeystream, secretKeystream);
  return { reproduces, won: reproduces, returnedKeystream, secretKeystream };
}

/** What the program asked for, read from the game's log. */
export interface OracleUse {
  readonly encryptions: number;
  readonly candidates: number;
  readonly checks: number;
  readonly accepted: number;
}

export function oracleUse(log: readonly KitLogEntry[]): OracleUse {
  const sum = (method: string, size: (entry: KitLogEntry) => number): number =>
    log.filter((entry) => entry.method === method).reduce((total, entry) => total + size(entry), 0);
  return {
    encryptions: sum('encrypt', () => 1),
    candidates: sum('encrypt_candidates', (entry) => ((entry.input as unknown[])[0] as unknown[]).length),
    checks: sum('decrypt', (entry) => (entry.input as unknown[]).length),
    accepted: sum('decrypt', (entry) => (entry.output as boolean[]).filter(Boolean).length),
  };
}

function useSentence(use: OracleUse, exercise: CandidateExercise): string {
  const candidates = `${count(use.candidates)} candidate ${use.candidates === 1 ? 'seed' : 'seeds'}`;
  if (exercise === 'known-plaintext') {
    return `Your program made ${use.encryptions} encryption ${use.encryptions === 1 ? 'query' : 'queries'} and sent ${candidates} to encrypt_candidates.`;
  }
  return `Your program sent ${candidates} to encrypt_candidates and ${count(use.checks)} ${use.checks === 1 ? 'pair' : 'pairs'} to the decryption oracle, which accepted ${use.accepted}.`;
}

/** Say what happened in plain words. */
export function explainRecovery(
  result: RecoveryEvaluation,
  seed: number,
  plan: CandidatePlan,
  use: OracleUse,
): { readonly title: string; readonly detail: string } {
  const used = useSentence(use, plan.exercise);
  if (result.won) {
    // A program that never asked the oracle with the secret key can still win by chance. Then the result says so.
    const lucky = `there is no test, so this win was a lucky guess. A guess wins 1 game in ${count(KEYSPACE)}.`;
    const why = plan.exercise === 'known-plaintext'
      ? (use.encryptions === 0 ? `Without the encryption query ${lucky}` : 'One known plaintext gave you a test for every candidate.')
      : (use.checks === 0 ? `Without a decryption query ${lucky}` : 'Without any known plaintext, the decryption oracle gave you the test.');
    return {
      title: 'Seed recovered',
      detail: `Seed ${seedText(seed)} makes a key whose keystream block, ${hexString(result.returnedKeystream)}, equals the secret key's block. ${used} ${why}`,
    };
  }
  const hint = plan.exercise === 'known-plaintext'
    ? 'Compare each candidate with something that only the right key can reproduce.'
    : `With only the intercepted ciphertext, every candidate is equally possible, and a guess wins 1 game in ${count(KEYSPACE)}.`;
  return {
    title: 'Wrong seed',
    detail: `Your seed, ${seedText(seed)}, makes a key whose keystream block is ${hexString(result.returnedKeystream)}. The secret key's block was ${hexString(result.secretKeystream)}, from seed ${seedText(plan.seed)}. ${used} ${hint}`,
  };
}

const ANSWER_SHAPE = `recover(oracle) must return the secret seed as a whole number (int) from 0 to ${count(KEYSPACE - 1)}.`;

/** Read the returned seed strictly. Anything malformed ends the game as an error. */
export function readSeed(raw: unknown): number {
  if (typeof raw === 'boolean') throw new Error(`${ANSWER_SHAPE} You returned ${raw ? 'True' : 'False'}.`);
  if (raw instanceof Uint8Array) throw new Error(`${ANSWER_SHAPE} You returned bytes.`);
  if (typeof raw === 'string') throw new Error(`${ANSWER_SHAPE} You returned text: use int(...) to turn it into a number.`);
  if (typeof raw !== 'number' || !Number.isInteger(raw)) throw new Error(ANSWER_SHAPE);
  if (raw < 0 || raw >= KEYSPACE) {
    throw new Error(`Your seed, ${raw}, is outside the disclosed keyspace, 0 to ${count(KEYSPACE - 1)}.`);
  }
  return raw;
}

const isEmpty = (argument: unknown): boolean =>
  argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);

function readMessage(value: unknown, where: string): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new Error(`${where}: the message must be bytes, exactly ${BLOCK} bytes (one block), for example bytes(16).`);
  }
  if (value.length !== BLOCK) {
    throw new Error(`${where}: the message must be exactly ${BLOCK} bytes (one block), but you sent ${value.length}.`);
  }
  return value;
}

function readSeeds(value: unknown, where: string): number[] {
  if (!Array.isArray(value)) throw new Error(`${where}: the seeds must be a list of whole numbers, for example [0, 1, 2].`);
  if (value.length < 1 || value.length > BATCH_LIMIT) {
    throw new Error(`${where} takes 1 to ${BATCH_LIMIT} seeds in one call, but you sent ${value.length}.`);
  }
  value.forEach((item: unknown, index) => {
    if (typeof item !== 'number' || !Number.isInteger(item) || item < 0 || item >= KEYSPACE) {
      throw new Error(`${where}: seed ${index} in your list is not a whole number from 0 to ${count(KEYSPACE - 1)}.`);
    }
  });
  return value as number[];
}

function readPairs(value: unknown): Uint8Array[][] {
  if (!Array.isArray(value)) throw new Error('oracle.decrypt takes one list of [ciphertext, tag] pairs, for example oracle.decrypt([[c, t]]).');
  if (value.length < 1 || value.length > BATCH_LIMIT) {
    throw new Error(`oracle.decrypt takes 1 to ${BATCH_LIMIT} pairs in one call, but you sent ${value.length}.`);
  }
  value.forEach((pair: unknown, index) => {
    const ok = Array.isArray(pair) && pair.length === 2
      && pair.every((part: unknown) => part instanceof Uint8Array && part.length === BLOCK);
    if (!ok) throw new Error(`oracle.decrypt: pair ${index} must be [ciphertext, tag]: two values of ${BLOCK} bytes each.`);
  });
  return value as Uint8Array[][];
}

/** The two-argument helper arrives as [seeds, message]; its cost is the number of seeds. */
const candidateCost = (argument: unknown): number =>
  Array.isArray(argument) && argument.length === 2 && Array.isArray(argument[0]) ? argument[0].length : 1;
const pairCost = (argument: unknown): number => (Array.isArray(argument) ? argument.length : 1);

export interface CandidateGameOptions {
  /** A fixed plan for tests. Real games always draw a new one. */
  readonly plan?: CandidatePlan;
}

/** One fresh game for the browser Challenge. */
export function createCandidateChallenge(
  exercise: CandidateExercise,
  options: CandidateGameOptions = {},
): StudentGame<number> {
  const plan = options.plan ?? randomPlan(exercise);
  const key = deriveToyKey(plan.seed);
  const knownPlaintext = exercise === 'known-plaintext';
  const info: WireValue = {
    keyspace: KEYSPACE,
    nonce: new Uint8Array(TOY_NONCE),
    ad: new Uint8Array(TOY_AD),
    budget: BUDGET,
    batch_limit: BATCH_LIMIT,
    call_limit: CALL_LIMIT,
    ...(knownPlaintext ? { encrypt_limit: ENCRYPT_LIMIT } : { intercepted: interceptedCiphertext(plan) }),
  };

  let calls = 0;
  const countCall = (): void => {
    calls += 1;
    if (calls > CALL_LIMIT) {
      throw new Error(`This game allows at most ${CALL_LIMIT} calls of its counted oracle methods. Put up to ${BATCH_LIMIT} items into one call.`);
    }
  };
  let encryptions = 0;

  const encryptCandidates: KitMethod = {
    counted: true,
    cost: candidateCost,
    run(argument): WireValue {
      countCall();
      const usage = 'oracle.encrypt_candidates takes a list of seeds and then a message, for example oracle.encrypt_candidates([0, 1, 2], bytes(16)).';
      if (!Array.isArray(argument) || argument.length !== 2) throw new Error(usage);
      const seeds = readSeeds(argument[0], 'oracle.encrypt_candidates');
      const message = readMessage(argument[1], 'oracle.encrypt_candidates');
      // The lab's own key derivation and encryption, once for every candidate.
      return seeds.map((seed) => seal(deriveToyKey(seed), message));
    },
  };

  const methods: Record<string, KitMethod> = knownPlaintext
    ? {
        encrypt: {
          counted: true,
          cost: () => 1,
          run(argument): WireValue {
            countCall();
            encryptions += 1;
            if (encryptions > ENCRYPT_LIMIT) {
              throw new Error('The encryption oracle answers one message per game. A second message under the same nonce would reuse it.');
            }
            return seal(key, readMessage(argument, 'oracle.encrypt'));
          },
        },
        encrypt_candidates: encryptCandidates,
      }
    : {
        encrypt_candidates: encryptCandidates,
        decrypt: {
          counted: true,
          cost: pairCost,
          run(argument): WireValue {
            countCall();
            // The lab's own decryption oracle, holding the secret key. It answers only accept or reject.
            return readPairs(argument).map(([ciphertext, tag]) =>
              decryptOracle(key, new Uint8Array(TOY_NONCE), ciphertext!, new Uint8Array(TOY_AD), tag!).valid);
          },
        },
      };

  return createBudgetedGame<number>({
    budget: BUDGET,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!isEmpty(argument)) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
      ...methods,
    },
    parseResult: readSeed,
    judge(answer: number, log: readonly KitLogEntry[]): KitJudgement {
      const result = evaluateRecovery(answer, plan.seed);
      const use = oracleUse(log);
      return {
        won: result.won,
        ...explainRecovery(result, answer, plan, use),
        record: {
          exercise,
          keyspace: KEYSPACE,
          secret_seed: plan.seed,
          returned_seed: answer,
          secret_keystream_block: hexString(result.secretKeystream),
          returned_keystream_block: hexString(result.returnedKeystream),
          reproduces_keystream: result.reproduces,
          encryption_queries: use.encryptions,
          candidate_seeds_sent: use.candidates,
          decryption_checks: use.checks,
          accepted_forgeries: use.accepted,
          ...(knownPlaintext ? {} : { intercepted: hexString(interceptedCiphertext(plan)) }),
        },
      };
    },
  });
}
