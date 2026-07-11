"""Diffie-Hellman attacks: BSGS, Pohlig-Hellman, small subgroup, parameter check."""

import math

from .number_theory import modinv


# ── Baby-step Giant-step ───────────────────────────────────────────

def bsgs(g, h, p, n=None):
    """Baby-step giant-step discrete log.

    Find x in [0, n) such that g^x ≡ h (mod p).
    If n is None, n = p.
    """
    if n is None:
        n = p
    m = math.isqrt(n) + 1

    baby = {}
    cur = 1
    for j in range(m):
        if cur not in baby:
            baby[cur] = j
        cur = (cur * g) % p

    factor = pow(g, -m, p)
    cur = h
    for i in range(m):
        if cur in baby:
            x = i * m + baby[cur]
            if x < n:
                return x
        cur = (cur * factor) % p

    return None


# ── Pohlig-Hellman ─────────────────────────────────────────────────

def _trial_factor(n, limit=1_000_000):
    """Return prime factors of n up to limit (with multiplicity)."""
    factors = []
    d = 2
    while d <= limit and n > 1:
        while n % d == 0:
            factors.append(d)
            n //= d
        d += 1 if d == 2 else 2
    if n > 1 and n <= limit:
        factors.append(n)
    return factors


def _crt(congruences, moduli):
    """Chinese Remainder Theorem.

    congruences: list of residues
    moduli: list of coprime moduli
    Returns x such that x ≡ congruences[i] (mod moduli[i]).
    """
    x = 0
    M = 1
    for m in moduli:
        M *= m
    for a, m in zip(congruences, moduli):
        Mi = M // m
        inv = modinv(Mi % m, m)
        x = (x + a * Mi * inv) % M
    return x


def pohlig_hellman(g, h, p, factors=None):
    """Solve DLP g^x ≡ h (mod p) using Pohlig-Hellman.

    If factors is None, trial-factor p-1 up to 1_000_000.
    Returns x or None.
    """
    n = p - 1

    if factors is None:
        factors = _trial_factor(n)

    # Group repeated factors
    prime_powers = {}
    for f in factors:
        prime_powers[f] = prime_powers.get(f, 0) + 1

    congruences = []
    moduli = []

    for prime, exp in prime_powers.items():
        q = prime ** exp
        gi = pow(g, n // q, p)
        hi = pow(h, n // q, p)

        xi = bsgs(gi, hi, p, q)
        if xi is not None:
            congruences.append(xi)
            moduli.append(q)

    if not congruences:
        return None

    return _crt(congruences, moduli)


# ── Small Subgroup Attack ──────────────────────────────────────────

def small_subgroup_attack(public_key, base_point, p, factor):
    """Small subgroup attack.

    Given a malicious generator g = base_point^(p-1)/factor,
    the public key is g^secret. Brute-force to recover
    secret mod factor.

    public_key: the received public key
    base_point: the original generator
    p: modulus
    factor: a small divisor of p-1

    Returns secret mod factor, or None.
    """
    # g = base_point^((p-1)/factor)
    g = pow(base_point, (p - 1) // factor, p)
    if g == 1:
        return 1
    h = pow(public_key, (p - 1) // factor, p)

    # Brute-force: find x in [0, factor) such that g^x ≡ h
    cur = 1
    for x in range(factor):
        if cur == h:
            return x
        cur = (cur * g) % p
    return None


# ── DH Parameter Check ─────────────────────────────────────────────

def find_small_factors(n, limit=100_000):
    """Find small factors of n by trial division up to limit."""
    factors = []
    d = 2
    while d <= limit and n > 1:
        while n % d == 0:
            factors.append(d)
            n //= d
        d += 1 if d == 2 else 2
    if n > 1 and n <= limit:
        factors.append(n)
    return factors


def check_dh_parameters(p, g=None, subgroup_check_limit=100_000):
    """Analyze DH parameters for weaknesses.

    Returns a dict with analysis results.
    """
    result = {
        "p": p,
        "bits": p.bit_length(),
        "is_prime": False,
        "is_safe_prime": False,
        "g": g,
        "small_factors_of_p_minus_1": [],
        "subgroup_attacks": [],
        "warnings": [],
    }

    # Primality check (partial)
    if p > 2 and p % 2 != 0:
        small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
        result["is_prime"] = all(p % sp != 0 for sp in small_primes)

    # Check if safe prime: p = 2q + 1 where q is prime
    q = (p - 1) // 2
    if p > 3 and p % 4 == 3:
        small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
        result["is_safe_prime"] = all(q % sp != 0 for sp in small_primes)
        if result["is_safe_prime"]:
            result["warnings"].append("Safe prime detected — secure against Pohlig-Hellman")
        else:
            result["warnings"].append("NOT a safe prime — p-1 may have small factors")

    # Find small factors of p-1
    small = find_small_factors(p - 1, subgroup_check_limit)
    factored_portion = 1
    for f in small:
        factored_portion *= f
    remaining_bits = ((p - 1) // factored_portion).bit_length()

    result["small_factors_of_p_minus_1"] = small

    if small:
        result["warnings"].append(
            f"Found {len(small)} small factor(s) of p-1: "
            f"{', '.join(str(f) for f in sorted(set(small)))}"
        )
        result["subgroup_attacks"] = [
            {
                "factor": f,
                "max_secret_bits": f.bit_length() - 1,
                "feasible": f <= 1_000_000,
            }
            for f in sorted(set(small))
        ]

    if remaining_bits < 100:
        result["warnings"].append(f"p-1 has only {remaining_bits} unknown bits after small factors — Pohlig-Hellman may fully recover the secret")

    # Check generator
    if g is not None:
        # Verify g is in valid range
        if g < 2 or g >= p:
            result["warnings"].append(f"Generator g={g} is out of range [2, p-1]")
        else:
            # Check order of g: g^((p-1)/factor) should not be 1 for small factors
            for f in sorted(set(small)):
                if pow(g, (p - 1) // f, p) == 1:
                    result["warnings"].append(
                        f"Generator g has small subgroup of order {f} — "
                        f"{f} bits of secret can be leaked"
                    )

    return result
