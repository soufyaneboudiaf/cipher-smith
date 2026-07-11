"""Hash Length Extension Attack — MD5, SHA1, SHA256."""

import struct


def _left_rotate(n, b):
    return ((n << b) | (n >> (32 - b))) & 0xffffffff


def _right_rotate(n, b):
    return ((n >> b) | (n << (32 - b))) & 0xffffffff


# ────────────────────────────────────────────────────────────────────
# MD5
# ────────────────────────────────────────────────────────────────────

_MD5_INIT = (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476)

_MD5_T = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
]

_MD5_ROUND1_S = [7, 12, 17, 22] * 4
_MD5_ROUND2_S = [5, 9, 14, 20] * 4
_MD5_ROUND3_S = [4, 11, 16, 23] * 4
_MD5_ROUND4_S = [6, 10, 15, 21] * 4

_MD5_ROUND2_K = [1, 6, 11, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12]
_MD5_ROUND3_K = [5, 8, 11, 14, 1, 4, 7, 10, 13, 0, 3, 6, 9, 12, 15, 2]
_MD5_ROUND4_K = [0, 7, 14, 5, 12, 3, 10, 1, 8, 15, 6, 13, 4, 11, 2, 9]


def _md5_f(x, y, z):
    return (x & y) | (~x & z)


def _md5_g(x, y, z):
    return (x & z) | (y & ~z)


def _md5_h(x, y, z):
    return x ^ y ^ z


def _md5_i(x, y, z):
    return y ^ (x | ~z)


def _md5_compress(state, block):
    A, B, C, D = state
    AA, BB, CC, DD = A, B, C, D
    M = list(struct.unpack('<16I', block))

    # Round 1
    for i in range(16):
        s = _MD5_ROUND1_S[i]
        A = (B + _left_rotate((A + _md5_f(B, C, D) + M[i] + _MD5_T[i]) & 0xffffffff, s)) & 0xffffffff
        A, B, C, D = D, A, B, C

    # Round 2
    for i in range(16):
        s = _MD5_ROUND2_S[i]
        k = _MD5_ROUND2_K[i]
        A = (B + _left_rotate((A + _md5_g(B, C, D) + M[k] + _MD5_T[16 + i]) & 0xffffffff, s)) & 0xffffffff
        A, B, C, D = D, A, B, C

    # Round 3
    for i in range(16):
        s = _MD5_ROUND3_S[i]
        k = _MD5_ROUND3_K[i]
        A = (B + _left_rotate((A + _md5_h(B, C, D) + M[k] + _MD5_T[32 + i]) & 0xffffffff, s)) & 0xffffffff
        A, B, C, D = D, A, B, C

    # Round 4
    for i in range(16):
        s = _MD5_ROUND4_S[i]
        k = _MD5_ROUND4_K[i]
        A = (B + _left_rotate((A + _md5_i(B, C, D) + M[k] + _MD5_T[48 + i]) & 0xffffffff, s)) & 0xffffffff
        A, B, C, D = D, A, B, C

    return (
        (A + AA) & 0xffffffff,
        (B + BB) & 0xffffffff,
        (C + CC) & 0xffffffff,
        (D + DD) & 0xffffffff,
    )


def md5_pad(msg_byte_length):
    """Return MD5 padding for a message of given byte length."""
    pad = b'\x80'
    zero_bytes = (56 - ((msg_byte_length + 1) % 64) + 64) % 64
    pad += b'\x00' * zero_bytes
    pad += struct.pack('<Q', msg_byte_length * 8)
    return pad


def md5(data, state=None, total_len=None):
    """Compute MD5 hash. If state is given, continue from that state."""
    if state is None:
        state = _MD5_INIT
        total_len = len(data)
    elif total_len is None:
        raise ValueError("total_len required when continuing from a state")

    padded = data + md5_pad(total_len)

    for i in range(0, len(padded), 64):
        block = padded[i:i + 64]
        state = _md5_compress(state, block)

    return struct.pack('<4I', *state).hex()


def md5_verify(data, expected_hex):
    """Verify an MD5 hash. Returns True if matches."""
    return md5(data) == expected_hex.lower()


def md5_extend(original_hash_hex, append_data, original_length):
    """MD5 length extension.

    Given hash(secret || original_message) as original_hash_hex,
    compute hash(secret || original_message || glue_padding || append_data).

    original_length is the byte length of (secret || original_message).
    append_data is the data to append (as bytes or str).
    """
    if isinstance(append_data, str):
        append_data = append_data.encode()

    state = struct.unpack('<4I', bytes.fromhex(original_hash_hex))
    glue_padding = md5_pad(original_length)
    total_len = original_length + len(glue_padding) + len(append_data)
    final_padding = md5_pad(total_len)

    data = append_data + final_padding
    for i in range(0, len(data), 64):
        block = data[i:i + 64]
        state = _md5_compress(state, block)

    return struct.pack('<4I', *state).hex()


# ────────────────────────────────────────────────────────────────────
# SHA1
# ────────────────────────────────────────────────────────────────────

_SHA1_INIT = (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0)

_SHA1_K = (0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6)


def _sha1_f(t, b, c, d):
    if t < 20:
        return (b & c) | (~b & d)
    elif t < 40:
        return b ^ c ^ d
    elif t < 60:
        return (b & c) | (b & d) | (c & d)
    return b ^ c ^ d


def _sha1_compress(state, block):
    H0, H1, H2, H3, H4 = state
    W = list(struct.unpack('>16I', block))

    for t in range(16, 80):
        W.append(_left_rotate(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1))

    a, b, c, d, e = H0, H1, H2, H3, H4

    for t in range(80):
        T = (_left_rotate(a, 5) + _sha1_f(t, b, c, d) + e + _SHA1_K[t // 20] + W[t]) & 0xffffffff
        e, d, c, b, a = d, c, _left_rotate(b, 30), a, T

    return (
        (H0 + a) & 0xffffffff,
        (H1 + b) & 0xffffffff,
        (H2 + c) & 0xffffffff,
        (H3 + d) & 0xffffffff,
        (H4 + e) & 0xffffffff,
    )


def sha1_pad(msg_byte_length):
    pad = b'\x80'
    zero_bytes = (56 - ((msg_byte_length + 1) % 64) + 64) % 64
    pad += b'\x00' * zero_bytes
    pad += struct.pack('>Q', msg_byte_length * 8)
    return pad


def sha1(data, state=None, total_len=None):
    if state is None:
        state = _SHA1_INIT
        total_len = len(data)
    elif total_len is None:
        raise ValueError("total_len required when continuing from a state")

    padded = data + sha1_pad(total_len)

    for i in range(0, len(padded), 64):
        block = padded[i:i + 64]
        state = _sha1_compress(state, block)

    return struct.pack('>5I', *state).hex()


def sha1_verify(data, expected_hex):
    return sha1(data) == expected_hex.lower()


def sha1_extend(original_hash_hex, append_data, original_length):
    if isinstance(append_data, str):
        append_data = append_data.encode()

    state = struct.unpack('>5I', bytes.fromhex(original_hash_hex))
    glue_padding = sha1_pad(original_length)
    total_len = original_length + len(glue_padding) + len(append_data)
    final_padding = sha1_pad(total_len)

    data = append_data + final_padding
    for i in range(0, len(data), 64):
        block = data[i:i + 64]
        state = _sha1_compress(state, block)

    return struct.pack('>5I', *state).hex()


# ────────────────────────────────────────────────────────────────────
# SHA256
# ────────────────────────────────────────────────────────────────────

_SHA256_INIT = (
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
)

_SHA256_K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)


def _sha256_sigma0(x):
    return _right_rotate(x, 2) ^ _right_rotate(x, 13) ^ _right_rotate(x, 22)


def _sha256_sigma1(x):
    return _right_rotate(x, 6) ^ _right_rotate(x, 11) ^ _right_rotate(x, 25)


def _sha256_lower_sigma0(x):
    return _right_rotate(x, 7) ^ _right_rotate(x, 18) ^ (x >> 3)


def _sha256_lower_sigma1(x):
    return _right_rotate(x, 17) ^ _right_rotate(x, 19) ^ (x >> 10)


def _sha256_ch(x, y, z):
    return (x & y) ^ (~x & z)


def _sha256_maj(x, y, z):
    return (x & y) ^ (x & z) ^ (y & z)


def _sha256_compress(state, block):
    H = state
    W = list(struct.unpack('>16I', block))

    for t in range(16, 64):
        W.append((
            _sha256_lower_sigma1(W[t - 2]) + W[t - 7] +
            _sha256_lower_sigma0(W[t - 15]) + W[t - 16]
        ) & 0xffffffff)

    a, b, c, d, e, f, g, h = H

    for t in range(64):
        T1 = (h + _sha256_sigma1(e) + _sha256_ch(e, f, g) + _SHA256_K[t] + W[t]) & 0xffffffff
        T2 = (_sha256_sigma0(a) + _sha256_maj(a, b, c)) & 0xffffffff
        h, g, f, e, d, c, b, a = g, f, e, (d + T1) & 0xffffffff, c, b, a, (T1 + T2) & 0xffffffff

    return tuple((H[i] + [a, b, c, d, e, f, g, h][i]) & 0xffffffff for i in range(8))


def sha256_pad(msg_byte_length):
    pad = b'\x80'
    zero_bytes = (56 - ((msg_byte_length + 1) % 64) + 64) % 64
    pad += b'\x00' * zero_bytes
    pad += struct.pack('>Q', msg_byte_length * 8)
    return pad


def sha256(data, state=None, total_len=None):
    if state is None:
        state = _SHA256_INIT
        total_len = len(data)
    elif total_len is None:
        raise ValueError("total_len required when continuing from a state")

    padded = data + sha256_pad(total_len)

    for i in range(0, len(padded), 64):
        block = padded[i:i + 64]
        state = _sha256_compress(state, block)

    return struct.pack('>8I', *state).hex()


def sha256_verify(data, expected_hex):
    return sha256(data) == expected_hex.lower()


def sha256_extend(original_hash_hex, append_data, original_length):
    if isinstance(append_data, str):
        append_data = append_data.encode()

    state = struct.unpack('>8I', bytes.fromhex(original_hash_hex))
    glue_padding = sha256_pad(original_length)
    total_len = original_length + len(glue_padding) + len(append_data)
    final_padding = sha256_pad(total_len)

    data = append_data + final_padding
    for i in range(0, len(data), 64):
        block = data[i:i + 64]
        state = _sha256_compress(state, block)

    return struct.pack('>8I', *state).hex()
