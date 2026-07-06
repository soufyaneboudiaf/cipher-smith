"""Classical cipher operations: Caesar, ROT13, Vigenère."""

import string


def caesar_encrypt(text: str, shift: int) -> str:
    result = []
    for c in text:
        if c.isupper():
            result.append(chr((ord(c) - ord('A') + shift) % 26 + ord('A')))
        elif c.islower():
            result.append(chr((ord(c) - ord('a') + shift) % 26 + ord('a')))
        else:
            result.append(c)
    return ''.join(result)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


def caesar_bruteforce(text: str) -> list[tuple[int, str]]:
    """Return all 25 shifts with their results."""
    results = []
    for shift in range(1, 26):
        plain = caesar_decrypt(text, shift)
        results.append((shift, plain))
    return results


def rot13(text: str) -> str:
    return str.translate(text, str.maketrans(
        string.ascii_lowercase + string.ascii_uppercase,
        string.ascii_lowercase[13:] + string.ascii_lowercase[:13]
        + string.ascii_uppercase[13:] + string.ascii_uppercase[:13]
    ))


def vigenere_encrypt(text: str, key: str) -> str:
    if not key:
        raise ValueError("Key cannot be empty")
    key = key.lower()
    key_len = len(key)
    result = []
    key_idx = 0
    for c in text:
        if c.isalpha():
            shift = ord(key[key_idx % key_len]) - ord('a')
            if c.isupper():
                result.append(chr((ord(c) - ord('A') + shift) % 26 + ord('A')))
            else:
                result.append(chr((ord(c) - ord('a') + shift) % 26 + ord('a')))
            key_idx += 1
        else:
            result.append(c)
    return ''.join(result)


def vigenere_decrypt(text: str, key: str) -> str:
    if not key:
        raise ValueError("Key cannot be empty")
    key = key.lower()
    key_len = len(key)
    result = []
    key_idx = 0
    for c in text:
        if c.isalpha():
            shift = ord(key[key_idx % key_len]) - ord('a')
            if c.isupper():
                result.append(chr((ord(c) - ord('A') - shift) % 26 + ord('A')))
            else:
                result.append(chr((ord(c) - ord('a') - shift) % 26 + ord('a')))
            key_idx += 1
        else:
            result.append(c)
    return ''.join(result)


def is_mostly_alpha(text: str, threshold: float = 0.6) -> bool:
    """Check if a high enough proportion of the text is alphabetic."""
    if not text:
        return False
    alpha = sum(1 for c in text if c.isalpha())
    return alpha / len(text) >= threshold
