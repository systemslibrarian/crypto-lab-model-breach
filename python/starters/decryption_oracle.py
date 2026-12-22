# Model Breach, exercise 2: find the secret seed with a decryption oracle and no known plaintext.
#
# The secret key is made from a seed from 0 to 4,095 by the page's public toy key derivation.
#
#   oracle.info()["intercepted"]           16 bytes of ciphertext of a secret message that you
#                                          never see. You did not capture its tag.
#   oracle.encrypt_candidates(seeds, msg)  for each seed (up to 512 in one call): the
#                                          [ciphertext, tag] that the key made from that seed
#                                          sends for the 16-byte message msg
#   oracle.decrypt(pairs)                  pairs is a list of [ciphertext, tag] pairs, 16 + 16
#                                          bytes each, up to 512 in one call. For each pair:
#                                          True when the server, which holds the secret key,
#                                          accepts the tag, else False
#
# Budget: 8,192 queries in one game. Each seed and each pair costs one query.
# Return the secret seed as a whole number (int).


def recover(oracle) -> int:
    info = oracle.info()
    intercepted = info["intercepted"]
    print("intercepted:", intercepted.hex())

    # What plaintext would the keys made from seeds 0, 1 and 2 give for the intercepted bytes?
    # This example costs 3 of your 8,192 queries. Delete it when you write your search,
    # or your search may go over the budget.
    for seed, (keystream, tag) in zip([0, 1, 2], oracle.encrypt_candidates([0, 1, 2], bytes(16))):
        print(seed, "implies the plaintext", xor(intercepted, keystream).hex())

    # TODO: find a test that tells the secret key's candidate apart, then try every seed.
    return 0
