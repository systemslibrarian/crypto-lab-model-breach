# Model Breach, exercise 1: find the secret seed with one known plaintext.


def recover(oracle) -> int:
    keyspace = oracle.info()["keyspace"]

    # The one encryption query: 16 zero bytes under the secret key.
    # The cipher computes ciphertext = plaintext XOR keystream, and 0 XOR keystream = keystream,
    # so this ciphertext IS the secret key's first keystream block.
    keystream, _tag = oracle.encrypt(bytes(16))

    # The same zero block under each candidate key gives that candidate's keystream block.
    # Only the secret key reproduces the observed block: a wrong key matches all 16 bytes
    # by chance with probability 2**-128. One known plaintext tests every candidate.
    for start in range(0, keyspace, 512):
        seeds = list(range(start, min(start + 512, keyspace)))
        for seed, (ciphertext, _) in zip(seeds, oracle.encrypt_candidates(seeds, bytes(16))):
            if ciphertext == keystream:
                return seed
    return 0  # never reached: one candidate always matches
