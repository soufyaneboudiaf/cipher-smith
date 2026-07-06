"""Columnar transposition cipher operations."""

import math


def encrypt_columnar(text: str, key: str) -> str:
    """Encrypt using columnar transposition with the given key."""
    key_order = sorted(range(len(key)), key=lambda i: key[i].lower())
    num_rows = math.ceil(len(text) / len(key))
    padded = text.ljust(num_rows * len(key))
    result = []
    for col in key_order:
        for row in range(num_rows):
            idx = row * len(key) + col
            if idx < len(padded):
                result.append(padded[idx])
    return ''.join(result)


def decrypt_columnar(text: str, key: str) -> str:
    """Decrypt columnar transposition with the given key."""
    key_order = sorted(range(len(key)), key=lambda i: key[i].lower())
    num_cols = len(key)
    num_rows = math.ceil(len(text) / num_cols)
    num_full_cols = len(text) % num_cols
    if num_full_cols == 0:
        num_full_cols = num_cols

    col_lengths = [num_rows] * num_full_cols + [num_rows - 1] * (num_cols - num_full_cols)
    col_starts = {}
    pos = 0
    for col in key_order:
        col_starts[col] = pos
        pos += col_lengths[col]

    result = [''] * len(text)
    for col in key_order:
        start = col_starts[col]
        for row in range(col_lengths[col]):
            ct_idx = start + row
            pt_idx = row * num_cols + col
            if ct_idx < len(text):
                result[pt_idx] = text[ct_idx]
    return ''.join(result).rstrip('\x00')


def brute_columnar(text: str, max_key_len: int = 10) -> list[tuple[str, str, float]]:
    """Brute force columnar transposition for key lengths up to max_key_len."""
    from .utils import score_text
    import itertools

    results = []
    for key_len in range(2, max_key_len + 1):
        if len(text) < key_len:
            continue
        letters = [chr(ord('a') + i) for i in range(key_len)]
        for perm in itertools.permutations(letters):
            key = ''.join(perm)
            plain = decrypt_columnar(text, key)
            sc = score_text(plain)
            if sc > 2:
                results.append((key, plain, sc))
    results.sort(key=lambda x: x[2], reverse=True)
    return results[:20]
