"""The lab's four-block AESL teaching cipher and its toy key derivation, in plain Python.

For this classroom game only. This is the custom toy cipher of the Model Breach page, inspired by
HiAE but much smaller: four 16-byte state blocks instead of sixteen, its own initialization,
output rule and tag. It is not HiAE and must never protect real data.

    AESL(x)         one AES round with a zero round key: SubBytes, ShiftRows, MixColumns
    derive_key(s)   the page's public toy key derivation from a seed (32-byte key)
    encrypt(...)    ciphertext and 16-byte tag
    decrypt(...)    (True, plaintext) when the tag is right, else (False, None)

AESL is checked against FIPS 197, Appendix B, in tests/test_kit.py.
"""

NONCE = b"model-breach-n01"  # the page's TOY_NONCE
AD = b"toy-ad"  # the page's TOY_AD
C0 = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
C1 = bytes.fromhex("4a4093822299f31d0082efa98ec4e6c8")


def _xtime(b):
    return ((b << 1) ^ 0x1B) & 0xFF if b & 0x80 else b << 1


def _sbox():
    """The AES S-box: the inverse in GF(2^8) followed by the affine map."""
    log, exp = [0] * 256, [0] * 255
    value = 1
    for power in range(255):  # 3 generates the multiplicative group
        exp[power], log[value] = value, power
        value ^= _xtime(value)
    box = []
    for x in range(256):
        inverse = 0 if x == 0 else exp[(255 - log[x]) % 255]
        y = inverse
        for shift in range(1, 5):
            y ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        box.append(y ^ 0x63)
    return box


SBOX = _sbox()
# One table per row: the MixColumns column that the S-box output of a row-r byte adds.
_T = [[], [], [], []]
for _s in SBOX:
    _d, _t = _xtime(_s), _xtime(_s) ^ _s
    _T[0].append((_d << 24) | (_s << 16) | (_s << 8) | _t)
    _T[1].append((_t << 24) | (_d << 16) | (_s << 8) | _s)
    _T[2].append((_s << 24) | (_t << 16) | (_d << 8) | _s)
    _T[3].append((_s << 24) | (_s << 16) | (_t << 8) | _d)
T0, T1, T2, T3 = _T


def aesl(block):
    """One AES round without a round key, on 16 bytes in column order."""
    b = block
    out = 0
    for column in range(4):
        word = (T0[b[4 * column]] ^ T1[b[4 * ((column + 1) % 4) + 1]]
                ^ T2[b[4 * ((column + 2) % 4) + 2]] ^ T3[b[4 * ((column + 3) % 4) + 3]])
        out = (out << 32) | word
    return out.to_bytes(16, "big")


def xor(a, b):
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(16, "big")


def update(state, block):
    """S0 <- S1, S1 <- S2 ^ X, S2 <- S3, S3 <- AESL(S0 ^ S1) ^ AESL(S3) ^ X."""
    s0, s1, s2, s3 = state
    return (s1, xor(s2, block), s3, xor(xor(aesl(xor(s0, s1)), aesl(s3)), block))


def _blocks(data):
    """Zero-padded 16-byte blocks; empty data is one zero block, as on the page."""
    if not data:
        return [bytes(16)]
    return [data[i:i + 16].ljust(16, b"\0") for i in range(0, len(data), 16)]


def initial_state(key, nonce=NONCE, ad=AD):
    """The state after the eight initialization updates and the associated data."""
    if len(key) != 32 or len(nonce) != 16:
        raise ValueError("the key is 32 bytes and the nonce 16 bytes")
    k0, k1 = key[:16], key[16:]
    state = (xor(k0, C0), xor(k1, C1), xor(nonce, C0), aesl(xor(k0, nonce)))
    for i in range(8):
        state = update(state, C0 if i % 2 == 0 else C1)
    for block in _blocks(ad):
        state = update(state, block)
    return state


def _tag(state):
    return aesl(xor(xor(state[0], state[1]), xor(state[2], state[3])))


def encrypt_from(state, plaintext):
    ciphertext = b""
    for index, block in enumerate(_blocks(plaintext)):
        stream = aesl(xor(state[0], state[2]))
        out = xor(block, stream)
        state = update(state, block)
        ciphertext += out[:max(0, min(16, len(plaintext) - 16 * index))]
    return ciphertext, _tag(state)


def decrypt_from(state, ciphertext, tag):
    plaintext = b""
    for index, block in enumerate(_blocks(ciphertext)):
        out = xor(block, aesl(xor(state[0], state[2])))
        state = update(state, out)
        plaintext += out[:max(0, min(16, len(ciphertext) - 16 * index))]
    if _tag(state) != tag:
        return False, None
    return True, plaintext


def encrypt(key, plaintext, nonce=NONCE, ad=AD):
    return encrypt_from(initial_state(key, nonce, ad), plaintext)


def decrypt(key, ciphertext, tag, nonce=NONCE, ad=AD):
    return decrypt_from(initial_state(key, nonce, ad), ciphertext, tag)


def derive_key(seed):
    """The page's public toy key derivation: a 32-byte key from a 16-bit seed."""
    s = seed & 0xFFFF
    a = bytearray(16)
    a[0], a[1], a[2], a[3], a[15] = s & 0xFF, s >> 8, 0x9E, 0x37, 0x01
    b = bytearray(16)
    b[0], b[1], b[2], b[3], b[15] = s >> 8, s & 0xFF, 0xC2, 0x8D, 0x02
    block_a = aesl(bytes(a))
    return block_a + aesl(xor(bytes(b), block_a))
