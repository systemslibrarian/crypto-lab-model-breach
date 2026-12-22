# Model Breach, exercise 1: find the secret seed with one known plaintext.
#
# The secret key is made from a seed from 0 to 4,095 by the page's public toy key derivation.
#
#   oracle.info()                          the public facts and limits (free)
#   oracle.encrypt(message)                [ciphertext, tag] of one 16-byte message under the
#                                          SECRET key. Only once in a game.
#   oracle.encrypt_candidates(seeds, msg)  for each seed (up to 512 in one call): the
#                                          [ciphertext, tag] that the key made from that seed
#                                          sends for the 16-byte message msg
#
# Budget: 8,192 queries in one game. Each seed and each encrypt call costs one query.
# Return the secret seed as a whole number (int).


def recover(oracle) -> int:
    info = oracle.info()
    print("keyspace:", info["keyspace"], "seeds")

    # An example: what the keys made from seeds 0, 1 and 2 send for 16 zero bytes.
    for seed, (ciphertext, tag) in zip([0, 1, 2], oracle.encrypt_candidates([0, 1, 2], bytes(16))):
        print(seed, ciphertext.hex(), tag.hex())

    # TODO: find a test that only the secret key's candidate passes, then try every seed.
    return 0
