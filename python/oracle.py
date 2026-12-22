"""The Model Breach game: find the secret seed of the lab's four-block teaching cipher.

Every game draws a new secret seed from 0 to 4,095 and makes the key from it with the page's
public toy key derivation. You may encrypt any 16-byte message with any candidate key. To tell
which candidate is the secret one, you need a test:

    known-plaintext     one encryption query with the secret key, no decryption oracle
    decryption-oracle   no encryption query, only an intercepted ciphertext (no tag), but the
                        server answers whether it accepts a [ciphertext, tag] pair

You win when the key made from your seed produces the secret key's keystream block.

This file is a separate Python version of the game on the page. It uses only the Python standard
library and labkit/toy_cipher.py. It is about the custom toy cipher only, not about full HiAE.
"""

import secrets
from collections import namedtuple
from functools import lru_cache

from labkit import toy_cipher as toy

EXERCISES = ("known-plaintext", "decryption-oracle")
KEYSPACE = 4096
BLOCK = 16
BUDGET = 8192
BATCH_LIMIT = 512
CALL_LIMIT = 64
INFO_LIMIT = 8
ENCRYPT_LIMIT = 1

Plan = namedtuple("Plan", "exercise seed message")
Evaluation = namedtuple("Evaluation", "reproduces won returned_keystream secret_keystream")
Use = namedtuple("Use", "encryptions candidates checks accepted")
Result = namedtuple("Result", "won title detail record")

ANSWER_SHAPE = f"recover(oracle) must return the secret seed as a whole number (int) from 0 to {KEYSPACE - 1:,}."


def random_plan(exercise):
    """The secret seed and, for the decryption-oracle exercise, the secret message of one game."""
    return Plan(exercise, secrets.randbelow(KEYSPACE), secrets.token_bytes(BLOCK))


@lru_cache(maxsize=None)
def _candidate_state(seed):
    """The state of one candidate key after initialization and AD. The same for every game."""
    return toy.initial_state(toy.derive_key(seed))


def seal(seed, message):
    """The ciphertext and tag that the key made from `seed` sends for `message`."""
    return list(toy.encrypt_from(_candidate_state(seed), message))


def keystream_block(seed):
    """The first keystream block of the key made from `seed`: the ciphertext of one zero block."""
    return seal(seed, bytes(BLOCK))[0]


def intercepted_ciphertext(plan):
    return seal(plan.seed, plan.message)[0]


def evaluate(seed, secret_seed):
    returned, secret = keystream_block(seed), keystream_block(secret_seed)
    reproduces = returned == secret
    return Evaluation(reproduces, reproduces, returned, secret)


def _seed_text(seed):
    return f"{seed} (0x{seed:03x})"


def _use_sentence(use, exercise):
    candidates = f"{use.candidates:,} candidate {'seed' if use.candidates == 1 else 'seeds'}"
    if exercise == "known-plaintext":
        return (f"Your program made {use.encryptions} encryption {'query' if use.encryptions == 1 else 'queries'} "
                f"and sent {candidates} to encrypt_candidates.")
    return (f"Your program sent {candidates} to encrypt_candidates and {use.checks:,} "
            f"{'pair' if use.checks == 1 else 'pairs'} to the decryption oracle, which accepted {use.accepted}.")


def explain(result, seed, plan, use):
    """Say what happened in plain words: the same titles and details as the page."""
    used = _use_sentence(use, plan.exercise)
    if result.won:
        # A program that never asked the oracle with the secret key can still win by chance. Then the result says so.
        lucky = f"there is no test, so this win was a lucky guess. A guess wins 1 game in {KEYSPACE:,}."
        if plan.exercise == "known-plaintext":
            why = (f"Without the encryption query {lucky}" if use.encryptions == 0
                   else "One known plaintext gave you a test for every candidate.")
        else:
            why = (f"Without a decryption query {lucky}" if use.checks == 0
                   else "Without any known plaintext, the decryption oracle gave you the test.")
        return ("Seed recovered",
                f"Seed {_seed_text(seed)} makes a key whose keystream block, {result.returned_keystream.hex()}, "
                f"equals the secret key's block. {used} {why}")
    hint = ("Compare each candidate with something that only the right key can reproduce."
            if plan.exercise == "known-plaintext"
            else f"With only the intercepted ciphertext, every candidate is equally possible, and a guess wins 1 game in {KEYSPACE:,}.")
    return ("Wrong seed",
            f"Your seed, {_seed_text(seed)}, makes a key whose keystream block is {result.returned_keystream.hex()}. "
            f"The secret key's block was {result.secret_keystream.hex()}, from seed {_seed_text(plan.seed)}. {used} {hint}")


def _whole(value):
    """A whole number as the page sees it: an int, or a float with a whole value (5.0 arrives as 5)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def read_seed(raw):
    """Read the returned seed strictly, in the same order of checks as the page."""
    if raw is None:
        raise TypeError("recover(oracle) finished without returning anything. End it with return seed.")
    if isinstance(raw, bool):
        raise TypeError(f"{ANSWER_SHAPE} You returned {raw}.")
    if isinstance(raw, bytes):
        raise TypeError(f"{ANSWER_SHAPE} You returned bytes.")
    if isinstance(raw, str):
        raise TypeError(f"{ANSWER_SHAPE} You returned text: use int(...) to turn it into a number.")
    seed = _whole(raw)
    if seed is None:
        raise TypeError(ANSWER_SHAPE)
    if not 0 <= seed < KEYSPACE:
        raise ValueError(f"Your seed, {seed}, is outside the disclosed keyspace, 0 to {KEYSPACE - 1:,}.")
    return seed


def _one(arguments):
    """One argument arrives as itself and several arrive as a list, as on the page."""
    return arguments[0] if len(arguments) == 1 else list(arguments)


def _empty(argument):
    return argument is None or (isinstance(argument, (list, tuple)) and len(argument) == 0)


def _message(value, where):
    if not isinstance(value, bytes):
        raise TypeError(f"{where}: the message must be bytes, exactly {BLOCK} bytes (one block), for example bytes(16).")
    if len(value) != BLOCK:
        raise ValueError(f"{where}: the message must be exactly {BLOCK} bytes (one block), but you sent {len(value)}.")
    return value


def _seeds(value, where):
    if not isinstance(value, (list, tuple)):
        raise TypeError(f"{where}: the seeds must be a list of whole numbers, for example [0, 1, 2].")
    if not 1 <= len(value) <= BATCH_LIMIT:
        raise ValueError(f"{where} takes 1 to {BATCH_LIMIT} seeds in one call, but you sent {len(value)}.")
    seeds = []
    for index, item in enumerate(value):
        seed = _whole(item)
        if seed is None or not 0 <= seed < KEYSPACE:
            raise ValueError(f"{where}: seed {index} in your list is not a whole number from 0 to {KEYSPACE - 1:,}.")
        seeds.append(seed)
    return seeds


def _pairs(value):
    if not isinstance(value, (list, tuple)):
        raise TypeError("oracle.decrypt takes one list of [ciphertext, tag] pairs, for example oracle.decrypt([[c, t]]).")
    if not 1 <= len(value) <= BATCH_LIMIT:
        raise ValueError(f"oracle.decrypt takes 1 to {BATCH_LIMIT} pairs in one call, but you sent {len(value)}.")
    for index, pair in enumerate(value):
        ok = (isinstance(pair, (list, tuple)) and len(pair) == 2
              and all(isinstance(part, bytes) and len(part) == BLOCK for part in pair))
        if not ok:
            raise TypeError(f"oracle.decrypt: pair {index} must be [ciphertext, tag]: two values of {BLOCK} bytes each.")
    return [tuple(pair) for pair in value]


def _candidate_cost(argument):
    if isinstance(argument, (list, tuple)) and len(argument) == 2 and isinstance(argument[0], (list, tuple)):
        return len(argument[0])
    return 1


def _pair_cost(argument):
    return len(argument) if isinstance(argument, (list, tuple)) else 1


class _Game:
    """One fresh game. Your program receives its public methods as `oracle`."""

    def __init__(self, exercise, plan=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._plan = plan or random_plan(exercise)
        self._key = toy.derive_key(self._plan.seed)
        self._state = toy.initial_state(self._key)
        self._spent = 0
        self._calls = 0
        self._info_calls = 0
        self._use = {"encryptions": 0, "candidates": 0, "checks": 0, "accepted": 0}

    def _counted(self, name, cost):
        """The page's order: the budget first, then the call limit, then the method's own rules."""
        self._spent += cost
        if self._spent > BUDGET:
            raise RuntimeError(f"Over budget: this game allows {BUDGET} queries in total, and this call to oracle.{name} "
                               f"with {cost} {'input' if cost == 1 else 'inputs'} brings your total to {self._spent}. "
                               "The game ends as an error, never a win.")
        self._calls += 1
        if self._calls > CALL_LIMIT:
            raise RuntimeError(f"This game allows at most {CALL_LIMIT} calls of its counted oracle methods. "
                               f"Put up to {BATCH_LIMIT} items into one call.")

    def _info_extra(self):
        raise NotImplementedError

    def info(self, *arguments):
        """The public facts: the keyspace, the nonce, the associated data and the limits."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        if not _empty(_one(arguments)):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"keyspace": KEYSPACE, "nonce": toy.NONCE, "ad": toy.AD, "budget": BUDGET,
                "batch_limit": BATCH_LIMIT, "call_limit": CALL_LIMIT, **self._info_extra()}

    def encrypt_candidates(self, *arguments):
        """For each seed: [ciphertext, tag] that the key made from it sends for your 16-byte message."""
        argument = _one(arguments)
        self._counted("encrypt_candidates", _candidate_cost(argument))
        if not isinstance(argument, (list, tuple)) or len(argument) != 2:
            raise TypeError("oracle.encrypt_candidates takes a list of seeds and then a message, "
                            "for example oracle.encrypt_candidates([0, 1, 2], bytes(16)).")
        seeds = _seeds(argument[0], "oracle.encrypt_candidates")
        message = _message(argument[1], "oracle.encrypt_candidates")
        self._use["candidates"] += len(seeds)
        return [seal(seed, message) for seed in seeds]

    def finish(self, answer):
        seed = read_seed(answer)
        result = evaluate(seed, self._plan.seed)
        use = Use(**self._use)
        title, detail = explain(result, seed, self._plan, use)
        record = {"exercise": self._exercise, "keyspace": KEYSPACE, "secret_seed": self._plan.seed,
                  "returned_seed": seed, "secret_keystream_block": result.secret_keystream.hex(),
                  "returned_keystream_block": result.returned_keystream.hex(),
                  "reproduces_keystream": result.reproduces, "encryption_queries": use.encryptions,
                  "candidate_seeds_sent": use.candidates, "decryption_checks": use.checks,
                  "accepted_forgeries": use.accepted}
        if self._exercise == "decryption-oracle":
            record["intercepted"] = intercepted_ciphertext(self._plan).hex()
        return Result(result.won, title, detail, record)


class KnownPlaintextGame(_Game):
    def __init__(self, plan=None):
        super().__init__("known-plaintext", plan)
        self._encryptions = 0

    def _info_extra(self):
        return {"encrypt_limit": ENCRYPT_LIMIT}

    def encrypt(self, *arguments):
        """[ciphertext, tag] of your 16-byte message under the secret key. Once per game."""
        self._counted("encrypt", 1)
        self._encryptions += 1
        if self._encryptions > ENCRYPT_LIMIT:
            raise RuntimeError("The encryption oracle answers one message per game. "
                               "A second message under the same nonce would reuse it.")
        message = _message(_one(arguments), "oracle.encrypt")
        self._use["encryptions"] += 1
        return list(toy.encrypt_from(self._state, message))


class DecryptionOracleGame(_Game):
    def __init__(self, plan=None):
        super().__init__("decryption-oracle", plan)

    def _info_extra(self):
        return {"intercepted": intercepted_ciphertext(self._plan)}

    def decrypt(self, *arguments):
        """For each [ciphertext, tag] pair: True when the server, holding the secret key, accepts the tag."""
        argument = _one(arguments)
        self._counted("decrypt", _pair_cost(argument))
        pairs = _pairs(argument)
        verdicts = [toy.decrypt_from(self._state, ciphertext, tag)[0] for ciphertext, tag in pairs]
        self._use["checks"] += len(pairs)
        self._use["accepted"] += sum(verdicts)
        return verdicts


def create_game(exercise, plan=None):
    if exercise == "known-plaintext":
        return KnownPlaintextGame(plan)
    if exercise == "decryption-oracle":
        return DecryptionOracleGame(plan)
    raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
