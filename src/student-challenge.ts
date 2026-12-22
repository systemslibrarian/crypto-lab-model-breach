import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import decryptionOracleSolution from '../python/solutions/decryption_oracle.py?raw';
import knownPlaintextSolution from '../python/solutions/known_plaintext.py?raw';
import decryptionOracleStarter from '../python/starters/decryption_oracle.py?raw';
import knownPlaintextStarter from '../python/starters/known_plaintext.py?raw';
import {
  BATCH_LIMIT,
  BUDGET,
  CALL_LIMIT,
  INFO_LIMIT,
  KEYSPACE,
  createCandidateChallenge,
} from './challenge/candidate-search.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return 0; }';

const n = (value: number): string => value.toLocaleString('en-US');
const LAST = n(KEYSPACE - 1);

const RECOVERY_SUCCESS = `Success is the share of fresh games you won. A game counts as won only when the key made from your seed produces the secret key's first keystream block, and only the secret seed does that. The result is about this page's four-block toy cipher with a keyspace of ${n(KEYSPACE)} seeds. It says nothing about full HiAE.`;

const INPUT_HINT = `Return the secret seed as a whole number (int) from 0 to ${LAST}, for example return 1234.`;

const CANDIDATES_API = `oracle.encrypt_candidates(seeds, message) takes a list of seeds and one 16-byte message. For each seed it returns [ciphertext, tag]: what the key made from that seed sends for that message.`;

const KNOWN_API = `def recover(oracle) -> int. oracle.info() gives the keyspace (${n(KEYSPACE)} seeds) and the limits. oracle.encrypt(message) encrypts one 16-byte message with the secret key and returns [ciphertext, tag]. You may call it once in a game. ${CANDIDATES_API}`;

const ORACLE_API = `def recover(oracle) -> int. oracle.info()["intercepted"] is the 16-byte ciphertext of a secret message, without its tag. ${CANDIDATES_API} oracle.decrypt(pairs) takes a list of [ciphertext, tag] pairs, 16 + 16 bytes each. For each pair it returns True when the server accepts it and False when it does not.`;

const CONSTRUCTION =
  `The page's custom four-block teaching cipher, built from AESL, one AES round. It encrypts with ciphertext = plaintext XOR keystream, and its first keystream block is AESL(S0 XOR S2) of the state after initialization and the associated data. Every key is made from a seed from 0 to ${LAST} by the page's public toy key derivation. The nonce and the associated data are fixed and public, as in the live simulation.`;

const LIMITS = `One call may carry up to ${BATCH_LIMIT} items, and a game allows up to ${CALL_LIMIT} calls of the methods that cost queries. oracle.info() is free, up to ${INFO_LIMIT} times.`;

const READING = [
  { href: 'https://doi.org/10.6028/NIST.FIPS.197-upd1', label: 'FIPS 197: the AES round that AESL uses (SubBytes, ShiftRows, MixColumns)' },
];

const SCALE_NOTE = 'This is the page\'s toy cipher with a keyspace made small on purpose. Full HiAE has a 256-bit key and a different design. Nothing here is an attack on it.';

export const knownPlaintext: StudentExercise<number> = {
  id: 'breach-known-plaintext',
  label: 'Search with one known plaintext (no decryption oracle)',
  description: 'As in Scenario A: you may encrypt one message with the secret key, and there is no decryption oracle.',
  inputHint: INPUT_HINT,
  apiHint: KNOWN_API,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction: CONSTRUCTION,
    game: 'Every game draws a new secret seed. You may encrypt one 16-byte message of your choice with the secret key. Return the secret seed.',
    budget: `${n(BUDGET)} queries in one game. The encrypt call and each seed that you send to encrypt_candidates cost one query each. You may call encrypt once. ${LIMITS}`,
    predict: `Before you run anything, decide how many of the ${n(KEYSPACE)} candidates one encryption query can test, and how often your program will win.`,
    notes: [SCALE_NOTE],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: knownPlaintextStarter, apiHint: KNOWN_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: knownPlaintextSolution,
    title: 'Encrypt zeros once, then test every candidate',
    prediction: `Every fresh game is won: 100% success, with at most ${n(KEYSPACE + 1)} of the ${n(BUDGET)} queries.`,
    explanation:
      `The program encrypts 16 zero bytes with the secret key. Because 0 XOR keystream is the keystream, the ciphertext is the secret key's first keystream block. Then it asks for the same zero block under the candidate keys, ${BATCH_LIMIT} at a time, and stops at the first match. Exactly one of the ${n(KEYSPACE)} candidates gives the same block: for a wrong key, all 16 bytes match by chance with probability 2^-128. One known plaintext tests every candidate at once, so this search needs no decryption oracle. It works only because the page makes the keyspace small. A random 256-bit key cannot be searched like this.`,
  },
  createGame: () => createCandidateChallenge('known-plaintext'),
};

export const decryptionOracle: StudentExercise<number> = {
  id: 'breach-decryption-oracle',
  label: 'Search with a decryption oracle (no known plaintext)',
  description: 'As in the column "Toy scenario — decryption oracle exposed" under "Why the oracle changes everything": you hold one intercepted ciphertext without its tag, and the server tells you whether it accepts a ciphertext and tag.',
  inputHint: INPUT_HINT,
  apiHint: ORACLE_API,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction: `${CONSTRUCTION} The server holds the secret key. Its decryption oracle recomputes the tag and answers only accept or reject. It never returns a plaintext.`,
    game: 'Every game draws a new secret seed and a new secret 16-byte message. You see the ciphertext of that message, but not the message and not its tag. There is no encryption query. Return the secret seed.',
    budget: `${n(BUDGET)} queries in one game. Each seed that you send to encrypt_candidates and each pair that you send to decrypt cost one query each. That is enough for one encryption with every candidate key and one check of each. ${LIMITS}`,
    predict: 'Before you run anything, decide how many candidates the intercepted ciphertext alone can rule out, and how many decryption queries you need in the worst case.',
    notes: [SCALE_NOTE],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: decryptionOracleStarter, apiHint: ORACLE_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: decryptionOracleSolution,
    title: 'Make a forgery with every candidate and let the server judge',
    prediction: `Every fresh game is won: 100% success. In the worst case the program uses all ${n(BUDGET)} queries.`,
    explanation:
      `The intercepted ciphertext gives no test. Every candidate key turns it into some plaintext, and the secret message is random, so no candidate can be ruled out. The program therefore makes a forgery with each candidate key: the ciphertext and tag that this key sends for 16 zero bytes. The server checks each tag with the secret key and accepts only the forgery made with that key. A wrong key's tag is right with probability 2^-128. One decryption query tests one candidate, while one known plaintext tested all of them. So the decryption oracle does not make the search space smaller: it gives back the test that the missing plaintext took away. A deployment that answers no decryption queries, like Scenario A, leaves this attacker with no test. The published nonce-respecting key-recovery attacks on full HiAE (ePrint 2025/1203 and 2025/1180) also use forged-tag decryption queries, which the designers' key-recovery claim excludes. Their methods are very different, and their reported time costs, about 2^209 and at most 2^129, are far out of reach.`,
  },
  createGame: () => createCandidateChallenge('decryption-oracle'),
};

/** The shared quick reference says that recover() returns bytes. Here it returns a whole number. */
export const QUICK_REFERENCE =
  'Follow the starter\'s entry point: <code>recover(oracle) -&gt; int</code> returns the secret seed as a whole number, for example <code>return 1234</code>. Ciphertexts and tags arrive as bytes: compare them with <code>==</code>.';

export function mountModelBreachChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [knownPlaintext, decryptionOracle],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Find the secret seed of the toy key: first with one known plaintext, then with a decryption oracle and no known plaintext.',
    intro:
      'The live simulation searched the small keyspace for you, and "Why the oracle changes everything" compared two kinds of attacker. Now you write the search yourself in Python and measure how often it works. You can try every candidate key, but a search also needs a test that only the right key passes. In the first exercise one known plaintext gives you that test. In the second, only the decryption oracle does.',
    rules:
      `Every game draws a new secret seed from 0 to ${LAST} and makes the key from it with the page's public toy key derivation. In one game your program may spend ${n(BUDGET)} queries. Each seed sent to encrypt_candidates, the one encrypt call of the first exercise and each pair sent to decrypt cost one query. One call may carry up to ${BATCH_LIMIT} items, and a game allows up to ${CALL_LIMIT} such calls. You win a game when the key made from your seed produces the same first keystream block as the secret key. An exception, a wrong return type, a broken limit or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new secret seed. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows each oracle call of the last game and what came back. The secret seed and the secret key never reach your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how many candidates one encryption query can test, and how many one decryption query can test.',
        'Exercise 1: run the starter, then write the search. Read how many queries your program used.',
        'Exercise 2: run your program from exercise 1 and explain the error. Then try to tell the candidates apart with the intercepted ciphertext alone, and measure your success.',
        'Use the decryption oracle and measure again. Work out how many queries the worst case needs.',
        'Name what the decryption oracle gives back when no plaintext is known, and explain why a deployment without it, like Scenario A, stops this attack.',
      ],
      handIn: 'Hand in your two programs, the exported results of both exercises and your answers to steps 1 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'model-breach-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'model-breach-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('returns bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
    },
  });
}
