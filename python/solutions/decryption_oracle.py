# Model Breach, exercise 2: find the secret seed with a decryption oracle and no known plaintext.


def recover(oracle) -> int:
    keyspace = oracle.info()["keyspace"]

    # The intercepted ciphertext gives no test: every candidate key turns it into SOME
    # plaintext, and the secret message is random. So this program never looks at it.
    message = bytes(16)  # any message works: each candidate only needs a ciphertext and a tag
    for start in range(0, keyspace, 512):
        seeds = list(range(start, min(start + 512, keyspace)))
        # A forgery from each candidate key: what that key would send for our message.
        forgeries = oracle.encrypt_candidates(seeds, message)
        # The server checks each tag with the secret key. Only the forgery made with the
        # secret key carries the right tag; a wrong key's tag is right with probability 2**-128.
        accepted = oracle.decrypt(forgeries)
        for seed, ok in zip(seeds, accepted):
            if ok:
                return seed
    return 0  # never reached: the secret key's forgery is always accepted
