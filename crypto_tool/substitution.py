"""Substitution cipher solver using frequency analysis and hill climbing."""

import string
import random

from .utils import ENGLISH_FREQ, score_text


LETTERS = string.ascii_lowercase


def frequency_analysis(text: str) -> dict[str, float]:
    """Compute letter frequency distribution in text."""
    text = text.lower()
    letters = [c for c in text if c in LETTERS]
    total = len(letters)
    if total == 0:
        return {c: 0 for c in LETTERS}
    return {c: letters.count(c) / total * 100 for c in LETTERS}


def decrypt_substitution(ciphertext: str, key: dict[str, str]) -> str:
    """Decrypt using a substitution key mapping."""
    result = []
    for c in ciphertext:
        if c.islower():
            result.append(key.get(c, c))
        elif c.isupper():
            result.append(key.get(c.lower(), c.lower()).upper())
        else:
            result.append(c)
    return ''.join(result)


def solve_substitution(ciphertext: str, iterations: int = 1000) -> tuple[str, str, float]:
    """
    Solve a substitution cipher using hill-climbing with random restarts.
    Returns (best_key_string, best_plaintext, best_score).
    """
    cipher_lower = ''.join(c for c in ciphertext.lower() if c in LETTERS)
    if not cipher_lower:
        return '', '', 0.0

    # Build frequency-sorted cipher alphabet (most frequent -> a)
    freq = frequency_analysis(cipher_lower)
    sorted_cipher = sorted(freq.keys(), key=lambda c: freq[c], reverse=True)
    sorted_english = sorted(ENGLISH_FREQ.keys(), key=lambda c: ENGLISH_FREQ[c], reverse=True)

    # Initial mapping based on frequency ordering
    best_key = {}
    for sc, ec in zip(sorted_cipher, sorted_english):
        best_key[sc] = ec
    # Map remaining letters
    mapped = set(best_key.values())
    for c in LETTERS:
        if c not in best_key:
            for ec in LETTERS:
                if ec not in mapped:
                    best_key[c] = ec
                    mapped.add(ec)
                    break

    best_plain = decrypt_substitution(ciphertext, best_key)
    best_score = score_text(best_plain)

    # Hill climbing with random swaps
    for _ in range(iterations):
        key = best_key.copy()
        a, b = random.sample(LETTERS, 2)
        key[a], key[b] = key[b], key[a]
        plain = decrypt_substitution(ciphertext, key)
        sc = score_text(plain)
        if sc > best_score:
            best_key = key
            best_plain = plain
            best_score = sc

    key_string = ''.join(best_key.get(c, c) for c in LETTERS)
    return key_string, best_plain, best_score
