"""Number theory and RSA attack utilities for CTF challenges."""

import math
import random
from typing import Optional


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclidean algorithm. Returns (g, x, y) where ax + by = g = gcd(a, b)."""
    if a == 0:
        return b, 0, 1
    g, x1, y1 = egcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


def modinv(a: int, m: int) -> int:
    """Modular inverse of a mod m."""
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError(f"No modular inverse for {a} mod {m}")
    return x % m


def gcd(a: int, b: int) -> int:
    return math.gcd(a, b) if hasattr(math, 'gcd') else _gcd(a, b)


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def is_prime(n: int, k: int = 10) -> bool:
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    if n < 4:
        return True
    if n % 2 == 0:
        return False
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(k):
        a = random.randrange(2, n - 2) if hasattr(random, 'randrange') else random.randint(2, n - 2)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def pollard_rho(n: int) -> Optional[int]:
    """Pollard's Rho factorization. Returns a non-trivial factor or None."""
    if n % 2 == 0:
        return 2
    if n % 3 == 0:
        return 3
    import random
    x = random.randint(2, n - 2)
    y = x
    c = random.randint(1, n - 1)
    d = 1
    f = lambda x: (x * x + c) % n
    while d == 1:
        x = f(x)
        y = f(f(y))
        d = math.gcd(abs(x - y), n)
        if d == n:
            return None
    return d


def factorize(n: int) -> list[int]:
    """Factorizer using trial division + Pollard's Rho for larger numbers."""
    factors = []

    d = 2
    while d * d <= n and d <= 100_000:
        while n % d == 0:
            factors.append(d)
            n //= d
        d += 1 if d == 2 else 2

    if n > 1:
        # Try Pollard's Rho for remaining large factor
        if not is_prime(n):
            remaining = [n]
            while remaining:
                cur = remaining.pop()
                if is_prime(cur):
                    factors.append(cur)
                else:
                    f = pollard_rho(cur)
                    if f and f != cur:
                        remaining.append(f)
                        remaining.append(cur // f)
                    else:
                        factors.append(cur)
        else:
            factors.append(n)

    return sorted(factors)


def rsa_decrypt(c: int, d: int, n: int) -> int:
    """RSA decryption: m = c^d mod n."""
    return pow(c, d, n)


def rsa_encrypt(m: int, e: int, n: int) -> int:
    """RSA encryption: c = m^e mod n."""
    return pow(m, e, n)


def rsa_wiener_attack(e: int, n: int) -> Optional[int]:
    """
    Wiener's attack on RSA when d is small (d < n^0.25).
    Uses continued fractions to approximate d.
    Returns d if found, None otherwise.
    """
    def continued_fraction(num, den):
        cf = []
        while den:
            q = num // den
            cf.append(q)
            num, den = den, num - q * den
        return cf

    def convergents(cf):
        h_prev, k_prev = 0, 1
        h_curr, k_curr = 1, 0
        for a in cf:
            h_next = a * h_curr + h_prev
            k_next = a * k_curr + k_prev
            h_prev, k_prev = h_curr, k_curr
            h_curr, k_curr = h_next, k_next
            yield h_curr, k_curr

    cf = continued_fraction(e, n)
    for k, d in convergents(cf):
        if k == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # Solve for p, q: n - phi + 1 = p + q, and p*q = n
        # p and q are roots of x^2 - (n - phi + 1)x + n = 0
        b = n - phi + 1
        discriminant = b * b - 4 * n
        if discriminant < 0:
            continue
        sqrt_disc = int(math.isqrt(discriminant))
        if sqrt_disc * sqrt_disc != discriminant:
            continue
        p = (b + sqrt_disc) // 2
        q = (b - sqrt_disc) // 2
        if p * q == n:
            return d
    return None


def rsa_small_e_attack(c: int, e: int) -> Optional[int]:
    """
    Attack RSA when e is very small (3) and m^e < n (no modular reduction).
    Takes the e-th root.
    """
    m = round(c ** (1 / e))
    if pow(m, e) == c:
        return m
    # Try nearby values (floating point errors)
    for offset in range(-10, 11):
        candidate = m + offset
        if candidate >= 0 and pow(candidate, e) == c:
            return candidate
    return None


def rsa_common_factor_attack(n1: int, n2: int, e: int, c: int, which_n: int = 1) -> Optional[int]:
    """
    Attack when two RSA moduli share a common factor.
    which_n: 1 if c is encrypted with n1, 2 if with n2.
    """
    p = math.gcd(n1, n2)
    if p == 1 or p == n1:
        return None
    n = n1 if which_n == 1 else n2
    q = n // p
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    return pow(c, d, n)


def int_to_bytes(n: int) -> bytes:
    """Convert integer to bytes."""
    if n == 0:
        return b'\x00'
    hex_str = hex(n)[2:]
    if len(hex_str) % 2:
        hex_str = '0' + hex_str
    return bytes.fromhex(hex_str)


def bytes_to_int(b: bytes) -> int:
    """Convert bytes to integer."""
    return int.from_bytes(b, 'big')
