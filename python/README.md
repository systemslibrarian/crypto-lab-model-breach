# Model Breach Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-model-breach/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/known_plaintext.py` and read it. It prints what three candidate keys send.
2. Run it. It always answers seed 0, so it wins only about 1 game in 4,096.

   ```sh
   python3 run_game.py starters/known_plaintext.py
   ```

3. Change the program until it wins. Then do the same with `starters/decryption_oracle.py`.

On Windows, type `py` instead of `python3`.

## The game

The page's toy cipher is a custom four-block teaching cipher built from AESL, one AES round. It
encrypts with ciphertext = plaintext XOR keystream. Every key is made from a seed from 0 to 4,095
by the page's public toy key derivation. The nonce and the associated data are fixed and public.
Every game draws a new secret seed. Your program must return it as a whole number (`int`).

You win a game when the key made from your seed produces the same first keystream block as the
secret key. Only the secret seed does that.

| File | Your program has | It must return |
| --- | --- | --- |
| `known_plaintext.py` | one encryption with the secret key (`oracle.encrypt`), no decryption oracle | the secret seed |
| `decryption_oracle.py` | the ciphertext of a secret message without its tag (`oracle.info()["intercepted"]`), and a decryption oracle (`oracle.decrypt`), no encryption with the secret key | the secret seed |

The oracle methods:

- `oracle.info()`: the public facts and limits. Free, up to 8 times in a game.
- `oracle.encrypt(message)` (first exercise only): `[ciphertext, tag]` of one 16-byte message
  under the secret key. Once in a game.
- `oracle.encrypt_candidates(seeds, message)`: for each seed in the list, the `[ciphertext, tag]`
  that the key made from that seed sends for the 16-byte message.
- `oracle.decrypt(pairs)` (second exercise only): `pairs` is a list of `[ciphertext, tag]` pairs,
  16 + 16 bytes each. For each pair it returns `True` when the server, which holds the secret key,
  accepts the tag, and `False` when it does not. It never returns a plaintext.

The limits are the same as on the page:

- 8,192 queries in one game. The `encrypt` call, each seed that you send to `encrypt_candidates`
  and each pair that you send to `decrypt` cost one query each. That is enough for one encryption
  with every candidate key and one check of each.
- Up to 512 seeds or pairs in one call.
- Up to 64 calls of `encrypt`, `encrypt_candidates` and `decrypt` together in one game.

A broken rule ends the game as an error, never as a win, even when your program catches the
error. `run_game.py` prints what happened in each game, then your success rate with a 95%
interval. Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the rules of the game, as on the page.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/toy_cipher.py`: the page's toy cipher and its key derivation in plain Python, for this
  classroom game only. `labkit/helpers.py` has small byte helpers such as `xor`.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This game is about the page's toy cipher with a keyspace made small on purpose. Full HiAE has a
256-bit key and a different design. Nothing here is an attack on it.
