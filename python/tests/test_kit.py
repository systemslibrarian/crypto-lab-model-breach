"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import helpers  # noqa: E402
from labkit import toy_cipher as toy  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "candidate-search.json").read_text(encoding="utf-8"))
GAME = FIXTURE["game"]


def fixed_plan(exercise, seed=GAME["secret_seed"]):
    return oracle.Plan(exercise, seed, bytes.fromhex(GAME["secret_message"]))


def program(path, replace=None):
    text = (ROOT / path).read_text(encoding="utf-8")
    if replace:
        changed = text.replace(*replace)
        assert changed != text, replace
        text = changed
    namespace = {name: getattr(helpers, name) for name in helpers.__all__}
    exec(compile(text, str(path), "exec"), namespace)
    return namespace["recover"]


def play(recover, game):
    """Play one game through the same oracle that run_game.py gives a program."""
    view, errors = run_game.open_oracle(game)
    answer = recover(view)
    if errors:
        raise errors[0]
    return game.finish(run_game.as_sent(answer))


KNOWN_CONTROL = ("solutions/known_plaintext.py", ("if ciphertext == keystream:", "if True:"))
ORACLE_CONTROL = ("solutions/decryption_oracle.py",
                  ("accepted = oracle.decrypt(forgeries)", "accepted = [False] * len(forgeries)"))


class FixtureTests(unittest.TestCase):
    def test_published_and_independent_values_are_reproduced(self):
        for vector in FIXTURE["fips197_rounds"]:
            self.assertEqual(toy.aesl(bytes.fromhex(vector["start"])).hex(), vector["after_mix_columns"])
        self.assertEqual((toy.SBOX[0x00], toy.SBOX[0x53], toy.SBOX[0xFF]), (0x63, 0xED, 0x16))
        self.assertEqual((toy.NONCE.hex(), toy.AD.hex()), (FIXTURE["nonce"], FIXTURE["ad"]))
        self.assertEqual(oracle.KEYSPACE, FIXTURE["keyspace"])
        for candidate in FIXTURE["candidates"]:
            key = toy.derive_key(candidate["seed"])
            self.assertEqual(key.hex(), candidate["key"])
            ciphertext, tag = oracle.seal(candidate["seed"], bytes(16))
            self.assertEqual((ciphertext.hex(), tag.hex()), (candidate["zero_block_ciphertext"], candidate["zero_block_tag"]))
        m = FIXTURE["message_32"]
        key = toy.derive_key(m["seed"])
        ciphertext, tag = toy.encrypt(key, bytes.fromhex(m["plaintext"]))
        self.assertEqual((ciphertext.hex(), tag.hex()), (m["ciphertext"], m["tag"]))
        self.assertEqual(toy.decrypt(key, ciphertext, tag), (True, bytes.fromhex(m["plaintext"])))
        self.assertEqual(toy.decrypt(key, ciphertext, bytes.fromhex(m["tag_with_first_bit_flipped"])), (False, None))

    def test_game_values_are_reproduced(self):
        plan = fixed_plan("decryption-oracle")
        self.assertEqual(oracle.intercepted_ciphertext(plan).hex(), GAME["intercepted"])
        self.assertEqual(oracle.keystream_block(GAME["secret_seed"]).hex(), GAME["keystream_block"])
        game = oracle.create_game("decryption-oracle", plan)
        pairs = [[bytes.fromhex(f["ciphertext"]), bytes.fromhex(f["tag"])]
                 for f in (GAME["forgery_from_seed_4095"], GAME["forgery_from_seed_2748"])]
        self.assertEqual(game.decrypt(pairs), [GAME["forgery_from_seed_4095"]["accepted"], GAME["forgery_from_seed_2748"]["accepted"]])
        known = oracle.create_game("known-plaintext", fixed_plan("known-plaintext"))
        self.assertEqual(known.encrypt(bytes(16))[0].hex(), GAME["keystream_block"])
        # encrypt_candidates encrypts the message that it is given, with each candidate's key.
        forgery = GAME["forgery_from_seed_2748"]
        self.assertEqual([[c.hex(), t.hex()] for c, t in known.encrypt_candidates([2748, 4095], bytes.fromhex(forgery["message"]))][0],
                         [forgery["ciphertext"], forgery["tag"]])


class GameTests(unittest.TestCase):
    def test_info_discloses_only_public_values(self):
        common = {"keyspace": 4096, "nonce": bytes.fromhex(FIXTURE["nonce"]), "ad": bytes.fromhex(FIXTURE["ad"]),
                  "budget": 8192, "batch_limit": 512, "call_limit": 64}
        self.assertEqual(oracle.create_game("known-plaintext", fixed_plan("known-plaintext")).info(), {**common, "encrypt_limit": 1})
        self.assertEqual(oracle.create_game("decryption-oracle", fixed_plan("decryption-oracle")).info(),
                         {**common, "intercepted": bytes.fromhex(GAME["intercepted"])})
        names = lambda game: sorted(n for n in dir(game) if not n.startswith("_") and n != "finish" and callable(getattr(game, n)))  # noqa: E731
        self.assertEqual(names(oracle.create_game("known-plaintext")), ["encrypt", "encrypt_candidates", "info"])
        self.assertEqual(names(oracle.create_game("decryption-oracle")), ["decrypt", "encrypt_candidates", "info"])

    def test_solutions_win_and_controls_and_starters_lose(self):
        for exercise, path, control in (("known-plaintext", "solutions/known_plaintext.py", KNOWN_CONTROL),
                                        ("decryption-oracle", "solutions/decryption_oracle.py", ORACLE_CONTROL)):
            for _ in range(2):
                self.assertTrue(play(program(path), oracle.create_game(exercise)).won, exercise)
            self.assertTrue(play(program(path), oracle.create_game(exercise, fixed_plan(exercise, 4095))).won)
            # Control and starter answer seed 0: with any other secret seed they lose for certain.
            self.assertEqual(play(program(*control), oracle.create_game(exercise, fixed_plan(exercise))).title, "Wrong seed")
            starter = f"starters/{exercise.replace('-', '_')}.py"
            self.assertFalse(play(program(starter), oracle.create_game(exercise, fixed_plan(exercise))).won)

    def test_fresh_games_draw_new_secrets(self):
        plans = [oracle.random_plan("decryption-oracle") for _ in range(300)]
        self.assertGreater(len({p.seed for p in plans}), 250)
        self.assertTrue(all(0 <= p.seed < 4096 for p in plans))
        self.assertEqual(len({p.message for p in plans}), 300)
        self.assertTrue(all(len(p.message) == 16 for p in plans))

    def test_win_needs_the_secret_keystream_block(self):
        for exercise in oracle.EXERCISES:
            self.assertTrue(oracle.create_game(exercise, fixed_plan(exercise)).finish(2748).won)
            lost = oracle.create_game(exercise, fixed_plan(exercise)).finish(2747)
            self.assertFalse(lost.won)
            self.assertIn(f"The secret key's block was {GAME['keystream_block']}, from seed 2748 (0xabc).", lost.detail)
        self.assertEqual(oracle.evaluate(4095, 2748).returned_keystream.hex(), FIXTURE["candidates"][5]["zero_block_ciphertext"])

    def test_explanations_match_the_page(self):
        game = oracle.create_game("decryption-oracle", fixed_plan("decryption-oracle"))
        pairs = game.encrypt_candidates([2747, 2748, 2749], bytes(16))
        self.assertEqual(game.decrypt(pairs), [False, True, False])
        result = game.finish(2748)
        self.assertEqual(result.title, "Seed recovered")
        self.assertEqual(result.detail, f"Seed 2748 (0xabc) makes a key whose keystream block, {GAME['keystream_block']}, equals the secret key's block. "
                         "Your program sent 3 candidate seeds to encrypt_candidates and 3 pairs to the decryption oracle, which accepted 1. "
                         "Without any known plaintext, the decryption oracle gave you the test.")
        self.assertEqual(result.record["accepted_forgeries"], 1)
        self.assertEqual(result.record["intercepted"], GAME["intercepted"])
        missed = oracle.create_game("known-plaintext", fixed_plan("known-plaintext")).finish(5).record
        self.assertEqual((missed["secret_seed"], missed["returned_seed"], missed["reproduces_keystream"]), (2748, 5, False))
        self.assertNotIn("intercepted", missed)
        # A win without any query to the oracle that holds the secret key is named a lucky guess.
        lucky = "there is no test, so this win was a lucky guess. A guess wins 1 game in 4,096."
        guessed = oracle.create_game("known-plaintext", fixed_plan("known-plaintext"))
        guessed.encrypt_candidates([0, 1, 2], bytes(16))
        self.assertTrue(guessed.finish(2748).detail.endswith(
            f"Your program made 0 encryption queries and sent 3 candidate seeds to encrypt_candidates. Without the encryption query {lucky}"))
        self.assertTrue(oracle.create_game("decryption-oracle", fixed_plan("decryption-oracle")).finish(2748).detail.endswith(
            f"which accepted 0. Without a decryption query {lucky}"))
        rejected = oracle.create_game("decryption-oracle", fixed_plan("decryption-oracle"))
        rejected.decrypt([[bytes(16), bytes(16)]])
        self.assertTrue(rejected.finish(2748).detail.endswith("which accepted 0. Without any known plaintext, the decryption oracle gave you the test."))
        lost = oracle.create_game("known-plaintext", fixed_plan("known-plaintext")).finish(1)
        self.assertEqual(lost.detail, f"Your seed, 1 (0x001), makes a key whose keystream block is {FIXTURE['candidates'][1]['zero_block_ciphertext']}. "
                         f"The secret key's block was {GAME['keystream_block']}, from seed 2748 (0xabc). Your program made 0 encryption queries "
                         "and sent 0 candidate seeds to encrypt_candidates. Compare each candidate with something that only the right key can reproduce.")

    def test_wrong_answers_are_refused(self):
        shape = "recover(oracle) must return the secret seed as a whole number (int) from 0 to 4,095."
        finish = lambda answer: oracle.create_game("known-plaintext", fixed_plan("known-plaintext")).finish(answer)  # noqa: E731
        for answer, says in ((True, f"{shape} You returned True."), (b"\x01", f"{shape} You returned bytes."),
                             ("12", f"{shape} You returned text"), (1.5, shape), ([1], shape), ({"seed": 1}, shape),
                             (4096, "Your seed, 4096, is outside the disclosed keyspace, 0 to 4,095."),
                             (-1, "Your seed, -1, is outside the disclosed keyspace")):
            with self.assertRaises((TypeError, ValueError), msg=answer) as caught:
                finish(answer)
            self.assertIn(says, str(caught.exception))
        # 2748.0 reaches the page as the number 2748, so the kit accepts it too.
        self.assertTrue(finish(2748.0).won)

    def test_arguments_and_limits_are_checked_as_on_the_page(self):
        m = bytes(16)

        def refused(exercise, call, says):
            view, errors = run_game.open_oracle(oracle.create_game(exercise))
            with self.assertRaises(Exception) as caught:
                call(view)
            self.assertIn(says, str(caught.exception))
            # The first broken rule ends the game, even when the program catches the error.
            with self.assertRaises(Exception):
                view.info()

        refused("known-plaintext", lambda o: o.encrypt(bytes(15)), "oracle.encrypt: the message must be exactly 16 bytes (one block), but you sent 15.")
        refused("known-plaintext", lambda o: o.encrypt([0, 1]), "oracle.encrypt: the message must be bytes")
        refused("known-plaintext", lambda o: [o.encrypt(m), o.encrypt(m)], "The encryption oracle answers one message per game.")
        refused("known-plaintext", lambda o: o.encrypt_candidates([0, 1, 2]), "oracle.encrypt_candidates takes a list of seeds and then a message")
        refused("known-plaintext", lambda o: o.encrypt_candidates([0, 1]), "the seeds must be a list of whole numbers")
        refused("known-plaintext", lambda o: o.encrypt_candidates(list(range(513)), m), "takes 1 to 512 seeds in one call, but you sent 513.")
        refused("known-plaintext", lambda o: o.encrypt_candidates([0, 4096], m), "seed 1 in your list is not a whole number from 0 to 4,095.")
        refused("known-plaintext", lambda o: o.encrypt_candidates([True], m), "seed 0 in your list is not a whole number")
        refused("known-plaintext", lambda o: o.encrypt_candidates([5, -1], m), "seed 1 in your list is not a whole number from 0 to 4,095.")
        # The encrypt call costs one query of the budget, as on the page.
        refused("known-plaintext", lambda o: [o.encrypt_candidates(list(range(512)), m) for _ in range(16)] + [o.encrypt(m)],
                "this call to oracle.encrypt with 1 input brings your total to 8193.")
        refused("decryption-oracle", lambda o: o.encrypt_candidates([0], bytes(17)), "the message must be exactly 16 bytes (one block), but you sent 17.")
        refused("decryption-oracle", lambda o: o.decrypt(m, m), "oracle.decrypt: pair 0 must be [ciphertext, tag]: two values of 16 bytes each.")
        refused("decryption-oracle", lambda o: o.decrypt([[m, bytes(15)]]), "pair 0 must be [ciphertext, tag]")
        refused("decryption-oracle", lambda o: o.decrypt("pairs"), "oracle.decrypt takes one list of [ciphertext, tag] pairs")
        refused("decryption-oracle", lambda o: o.decrypt([[m, m, m]]), "pair 0 must be [ciphertext, tag]")
        # As on the page, the budget is checked before the rules of the call.
        refused("decryption-oracle", lambda o: [o.encrypt_candidates(list(range(512)), m) for _ in range(16)] + [o.decrypt([[m, m, m]] * 513)],
                "this call to oracle.decrypt with 513 inputs brings your total to 8705.")
        refused("decryption-oracle", lambda o: o.decrypt([[m, m]] * 513), "takes 1 to 512 pairs in one call, but you sent 513.")
        refused("decryption-oracle", lambda o: o.info("x"), "Call oracle.info() with nothing between the parentheses.")
        refused("decryption-oracle", lambda o: [o.info() for _ in range(9)], "at most 8 calls to its public helper oracles")
        refused("decryption-oracle", lambda o: [o.encrypt_candidates(list(range(512)), m) for _ in range(16)] + [o.decrypt([[m, m]])],
                "Over budget: this game allows 8192 queries in total, and this call to oracle.decrypt with 1 input brings your total to 8193.")
        refused("known-plaintext", lambda o: [o.encrypt_candidates([i], m) for i in range(65)],
                "This game allows at most 64 calls of its counted oracle methods. Put up to 512 items into one call.")
        # A method that the exercise does not have is a plain Python error, on the page and here.
        for exercise, name in (("known-plaintext", "decrypt"), ("decryption-oracle", "encrypt")):
            view, _ = run_game.open_oracle(oracle.create_game(exercise))
            with self.assertRaises(AttributeError) as caught:
                getattr(view, name)
            self.assertIn(f"The oracle has no method '{name}'", str(caught.exception))

        # What the page cannot tell apart, the kit accepts too: tuples for lists, 5.0 for 5.
        game = oracle.create_game("decryption-oracle", fixed_plan("decryption-oracle"))
        pairs = game.encrypt_candidates((2748.0, 1), m)
        self.assertEqual(game.decrypt(tuple(tuple(p) for p in pairs)), [True, False])
        self.assertEqual(game.info(None)["keyspace"], 4096)

    def test_run_game_runs_as_a_command(self):
        for name in ("known_plaintext", "decryption_oracle"):
            done = subprocess.run([sys.executable, "-B", "run_game.py", f"solutions/{name}.py", "--trials", "2"],
                                  cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn(": 2/2 wins", done.stdout)


if __name__ == "__main__":
    unittest.main()
