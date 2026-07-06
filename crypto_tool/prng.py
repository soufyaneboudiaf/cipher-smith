"""PRNG crackers: LCG, MT19937, LFSR / Berlekamp-Massey."""

import math
from functools import reduce
from .utils import score_text


# ============================================================
# LCG Cracker
# ============================================================

def _extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, x, y = _extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def _modinv(a: int, m: int) -> int:
    g, x, _ = _extended_gcd(a, m)
    if g != 1:
        raise ValueError(f"No inverse: {a} mod {m}")
    return x % m


def recover_lcg_modulus(states: list[int]) -> int:
    """Recover LCG modulus m from observed consecutive states.
    
    Uses the relationship: m = gcd(t2*t0 - t1^2, t3*t1 - t2^2, ...)
    where t_n = x_{n+1} - x_n.
    """
    if len(states) < 6:
        raise ValueError("Need at least 6 consecutive states to recover modulus")
    
    diffs = [states[i+1] - states[i] for i in range(len(states)-1)]
    g = 0
    for i in range(len(diffs) - 3):
        t0, t1, t2, t3 = diffs[i], diffs[i+1], diffs[i+2], diffs[i+3]
        v1 = t2 * t0 - t1 * t1
        v2 = t3 * t1 - t2 * t2
        g = math.gcd(g, v1)
        g = math.gcd(g, v2)
    
    # g is a multiple of m; try to extract m
    if g < 0:
        g = -g
    
    # Try dividing by small primes to find the actual modulus
    for p in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]:
        while g % p == 0 and g // p > max(states):
            g //= p
    
    if g > 0 and all(s < g for s in states):
        return g
    return g


def recover_lcg_params(states: list[int]) -> tuple[int, int, int]:
    """Recover full LCG parameters (m, a, c) from observed states.
    
    Returns (modulus, multiplier, increment).
    """
    if len(states) < 6:
        raise ValueError("Need at least 6 consecutive states")
    
    m = recover_lcg_modulus(states)
    if m <= 0:
        raise ValueError("Could not recover modulus")
    
    a = ((states[2] - states[1]) * _modinv((states[1] - states[0]) % m, m)) % m
    c = (states[1] - a * states[0]) % m
    
    return m, a, c


def predict_lcg(m: int, a: int, c: int, state: int, n: int = 1) -> list[int]:
    """Predict next n values from given state using LCG parameters."""
    results = []
    cur = state
    for _ in range(n):
        cur = (a * cur + c) % m
        results.append(cur)
    return results


def crack_lcg(states: list[int]) -> dict:
    """Full LCG recovery from observed states.
    
    Returns dict with m, a, c, next_values or error message.
    """
    try:
        m, a, c = recover_lcg_params(states)
        next_vals = predict_lcg(m, a, c, states[-1], 5)
        return {
            "status": "ok",
            "modulus": m,
            "multiplier": a,
            "increment": c,
            "next_values": next_vals,
        }
    except Exception as e:
        return {"status": "error", "error": str(e)}


# ============================================================
# MT19937 Predictor
# ============================================================

MT19937_N = 624
MT19937_M = 397
MT19937_A = 0x9908B0DF
MT19937_U = 11
MT19937_D = 0xFFFFFFFF
MT19937_S = 7
MT19937_B = 0x9D2C5680
MT19937_T = 15
MT19937_C = 0xEFC60000
MT19937_L = 18
MT19937_LOWER_MASK = (1 << 31) - 1  # 0x7FFFFFFF
MT19937_UPPER_MASK = 1 << 31       # 0x80000000


class MT19937:
    """Standard MT19937 PRNG (Mersenne Twister)."""
    
    def __init__(self, seed: int | None = None):
        self.index = MT19937_N
        self.mt = [0] * MT19937_N
        if seed is not None:
            self.seed(seed)
    
    def seed(self, seed: int):
        self.mt[0] = seed & 0xFFFFFFFF
        for i in range(1, MT19937_N):
            self.mt[i] = (1812433253 * (self.mt[i-1] ^ (self.mt[i-1] >> 30)) + i) & 0xFFFFFFFF
        self.index = MT19937_N
    
    def twist(self):
        for i in range(MT19937_N):
            y = (self.mt[i] & MT19937_UPPER_MASK) | (self.mt[(i+1) % MT19937_N] & MT19937_LOWER_MASK)
            self.mt[i] = self.mt[(i + MT19937_M) % MT19937_N] ^ (y >> 1)
            if y & 1:
                self.mt[i] ^= MT19937_A
        self.index = 0
    
    def rand(self) -> int:
        if self.index >= MT19937_N:
            self.twist()
        y = self.mt[self.index]
        y ^= (y >> MT19937_U) & MT19937_D
        y ^= (y << MT19937_S) & MT19937_B
        y ^= (y << MT19937_T) & MT19937_C
        y ^= y >> MT19937_L
        self.index += 1
        return y & 0xFFFFFFFF


def _untemper(y: int) -> int:
    """Reverse the MT19937 tempering function."""
    # Reverse y ^= y >> L
    y ^= y >> MT19937_L
    
    # Reverse y ^= (y << T) & C
    y ^= (y << MT19937_T) & MT19937_C
    
    # Reverse y ^= (y << S) & B  (mask is 0x9D2C5680)
    # Bits: 0-6 depend on bits 0-6 only, 7-13 on 0-13, etc.
    tmp = y
    for _ in range(4):
        tmp = y ^ ((tmp << MT19937_S) & MT19937_B)
    y = tmp
    
    # Reverse y ^= (y >> U) & D (U=11, D=0xFFFFFFFF → y ^= y >> 11)
    y ^= y >> MT19937_U
    y ^= y >> (MT19937_U * 2)
    
    return y & 0xFFFFFFFF


def clone_mt19937(outputs: list[int]) -> MT19937:
    """Clone an MT19937 PRNG from 624 consecutive 32-bit outputs.
    
    Returns a MT19937 instance that will produce the same sequence.
    """
    if len(outputs) < MT19937_N:
        raise ValueError(f"Need at least {MT19937_N} consecutive outputs, got {len(outputs)}")
    
    mt = MT19937()
    mt.index = MT19937_N
    for i in range(MT19937_N):
        mt.mt[i] = _untemper(outputs[i])
    
    return mt


def crack_mt19937_seed(first_output: int, max_seed: int = 2**32 - 1) -> int | None:
    """Brute-force MT19937 seed given the first 32-bit output.
    
    Useful when seed is small (e.g., timestamp or 16-bit).
    """
    for seed in range(max_seed + 1):
        mt = MT19937(seed)
        if mt.rand() == first_output:
            return seed
        if seed % 1000000 == 0 and seed > 0:
            pass
    return None


def mt19937_keystream(seed: int, length: int) -> bytes:
    """Generate keystream bytes from MT19937 seeded with given seed."""
    mt = MT19937(seed)
    keystream = bytearray()
    while len(keystream) < length:
        val = mt.rand()
        keystream.extend(val.to_bytes(4, 'little'))
    return bytes(keystream[:length])


# ============================================================
# LFSR / Berlekamp-Massey
# ============================================================

def lfsr_next(state: int, taps: list[int], mask_bits: int) -> tuple[int, int]:
    """Step an LFSR forward. Returns (new_state, output_bit).
    
    taps: list of tap positions (0-indexed from LSB).
    mask_bits: number of bits in the LFSR register.
    """
    output = state & 1
    feedback = 0
    for t in taps:
        feedback ^= (state >> t) & 1
    state = (state >> 1) | (feedback << (mask_bits - 1))
    return state, output


def lfsr_generate(state: int, taps: list[int], mask_bits: int, n: int) -> list[int]:
    """Generate n bits from an LFSR."""
    bits = []
    for _ in range(n):
        state, b = lfsr_next(state, taps, mask_bits)
        bits.append(b)
    return bits


def berlekamp_massey(sequence: list[int]) -> tuple[list[int], int]:
    """Berlekamp-Massey algorithm to find minimal LFSR.
    
    Given a sequence of bits, finds the minimal-degree connection polynomial
    and the LFSR length.
    
    Returns (connection_polynomial_coeffs, lfsr_length).
    The polynomial is: C[0] + C[1]*x + C[2]*x^2 + ... + C[L]*x^L
    where C[0] = 1 always.
    """
    n = len(sequence)
    C = [1] + [0] * n  # Connection polynomial
    B = [1] + [0] * n  # Backup polynomial
    L = 0              # LFSR length
    m = 1              # Discrepancy position
    b = 1              # Last discrepancy
    
    for i in range(n):
        # Compute discrepancy d = sum_{j=0..L} C[j] * sequence[i-j]
        d = sequence[i]
        for j in range(1, L + 1):
            d ^= C[j] & sequence[i - j]
        
        if d == 0:
            m += 1
        else:
            T = C[:]
            # C = C - d/b * x^m * B
            for j in range(m, n + 1):
                if B[j - m]:
                    C[j] ^= 1
            
            if 2 * L <= i:
                L = i + 1 - L
                B = T[:]
                b = d
                m = 1
            else:
                m += 1
    
    # Trim trailing zeros from C
    while len(C) > L + 1:
        C.pop()
    
    return C, L


def get_lfsr_taps_from_poly(poly: list[int]) -> list[int]:
    """Convert connection polynomial to tap positions.
    
    Polynomial C[0] + C[1]*x + ... + C[L]*x^L
    Taps correspond to non-zero C[j] for j > 0.
    Returns tap positions (0-indexed from LSB).
    """
    taps = []
    for j, coeff in enumerate(poly):
        if coeff and j > 0:
            taps.append(j - 1)  # Convert polynomial degree to tap position
    return taps


def recover_lfsr(known_bits: list[int], max_len: int = 32) -> dict:
    """Recover LFSR structure from known output bits using Berlekamp-Massey.
    
    Returns dict with poly, length, taps, or error.
    """
    if len(known_bits) < 2 * max_len:
        return {"status": "error", "error": f"Need at least {2*max_len} bits"}
    
    poly, L = berlekamp_massey(known_bits[:2*max_len])
    taps = get_lfsr_taps_from_poly(poly)
    
    return {
        "status": "ok",
        "length": L,
        "polynomial": poly,
        "taps": taps,
        "n_coeffs": sum(poly),
    }


def predict_lfsr(state: int, taps: list[int], mask_bits: int, n: int) -> list[int]:
    """Generate n output bits from given LFSR state."""
    return lfsr_generate(state, taps, mask_bits, n)
