"""Utility functions for scoring and frequency analysis."""

import math
import string

ENGLISH_FREQ = {
    'a': 8.167, 'b': 1.492, 'c': 2.782, 'd': 4.253,
    'e': 12.702, 'f': 2.228, 'g': 2.015, 'h': 6.094,
    'i': 6.966, 'j': 0.153, 'k': 0.772, 'l': 4.025,
    'm': 2.406, 'n': 6.749, 'o': 7.507, 'p': 1.929,
    'q': 0.095, 'r': 5.987, 's': 6.327, 't': 9.056,
    'u': 2.758, 'v': 0.978, 'w': 2.360, 'x': 0.150,
    'y': 1.974, 'z': 0.074,
}

# Frequency table including space for XOR brute force
XOR_FREQ = {
    ' ': 18.3, 'e': 10.2, 't': 7.7, 'a': 6.8, 'o': 5.9,
    'i': 5.8, 'n': 5.5, 's': 5.1, 'h': 4.9, 'r': 4.8,
    'd': 3.5, 'l': 3.4, 'c': 2.6, 'u': 2.4, 'm': 2.1,
    'w': 1.9, 'f': 1.8, 'g': 1.7, 'y': 1.6, 'p': 1.5,
    'b': 1.3, 'v': 0.83, 'k': 0.69, 'j': 0.12, 'x': 0.14,
    'q': 0.10, 'z': 0.07,
}

COMMON_WORDS = {
    'the', 'be', 'to', 'of', 'and', 'a', 'in', 'that', 'have',
    'i', 'it', 'for', 'not', 'on', 'with', 'he', 'as', 'you',
    'do', 'at', 'this', 'but', 'his', 'by', 'from', 'they',
    'we', 'say', 'her', 'she', 'or', 'an', 'will', 'my', 'one',
    'all', 'would', 'there', 'their', 'what', 'so', 'up', 'out',
    'if', 'about', 'who', 'get', 'which', 'go', 'me', 'when',
    'make', 'can', 'like', 'time', 'no', 'just', 'him', 'know',
    'take', 'people', 'into', 'year', 'your', 'good', 'some',
    'could', 'them', 'see', 'other', 'than', 'then', 'now',
    'look', 'only', 'come', 'its', 'over', 'think', 'also',
    'back', 'after', 'use', 'two', 'how', 'our', 'work',
    'first', 'well', 'way', 'even', 'new', 'want', 'because',
    'any', 'these', 'give', 'day', 'most', 'us',
}


def score_text(text: str) -> float:
    """Score a string based on English letter frequency (higher = more English-like)."""
    if not text:
        return 0.0
    text_lower = text.lower()
    letters = [c for c in text_lower if c in string.ascii_lowercase]
    if not letters:
        return 0.0
    total = len(letters)
    score = 0.0
    for c, expected in ENGLISH_FREQ.items():
        observed = (text_lower.count(c) / total) * 100
        score += max(0, 100 - abs(observed - expected))
    return score / len(ENGLISH_FREQ)


def chi_squared(text: str) -> float:
    """Chi-squared statistic against English frequencies (lower = better fit)."""
    if not text:
        return float('inf')
    text_lower = text.lower()
    letters = [c for c in text_lower if c in string.ascii_lowercase]
    if not letters:
        return float('inf')
    total = len(letters)
    chi2 = 0.0
    for c in string.ascii_lowercase:
        observed = text_lower.count(c)
        expected = total * (ENGLISH_FREQ[c] / 100)
        if expected > 0:
            chi2 += (observed - expected) ** 2 / expected
    return chi2


def has_common_words(text: str, threshold: int = 2) -> bool:
    """Check if text contains enough common English words."""
    text_lower = text.lower()
    words = text_lower.translate(str.maketrans('', '', string.punctuation)).split()
    count = sum(1 for w in words if w in COMMON_WORDS)
    return count >= threshold


def is_printable(text: bytes) -> bool:
    """Check if bytes are mostly printable ASCII."""
    if not text:
        return False
    printable = 0
    for b in text:
        if 32 <= b <= 126 or b in (9, 10, 13):
            printable += 1
    return (printable / len(text)) > 0.9


def score_xor_text(text: str) -> float:
    """Score text using frequency including space. Better for short XOR outputs."""
    if not text:
        return -999
    text_lower = text.lower()
    chars = [c for c in text_lower if c in string.ascii_lowercase or c == ' ']
    if not chars:
        return -999
    total = len(chars)
    score = 0.0
    for c, expected in XOR_FREQ.items():
        observed = (text_lower.count(c) / total) * 100
        score += max(0, 100 - abs(observed - expected))
    score = score / len(XOR_FREQ)

    # Bonus for lowercase/uppercase ratio
    lower = sum(1 for c in text if c.islower())
    upper = sum(1 for c in text if c.isupper())
    total_alpha = lower + upper
    if total_alpha > 0:
        ratio = lower / total_alpha
        if ratio > 0.7:
            score += 5

    # Bonus for common short words
    for word in ['the', 'and', 'that', 'have', 'for', 'not', 'with', 'this']:
        if word in text_lower:
            score += 2

    # Penalty for rare characters
    rare = sum(1 for c in text.lower() if c in 'jqxz')
    score -= rare * 0.5

    return max(0, score)


def hamming_distance(b1: bytes, b2: bytes) -> int:
    """Compute Hamming (bit) distance between two byte sequences."""
    dist = 0
    for a, b in zip(b1, b2):
        diff = a ^ b
        while diff:
            dist += diff & 1
            diff >>= 1
    return dist


def hamming_normalized(data: bytes, key_size: int) -> float:
    """Average normalized Hamming distance for a given key size."""
    if len(data) < 4 * key_size:
        return float('inf')
    chunks = [data[i * key_size:(i + 1) * key_size] for i in range(4)]
    dists = []
    for i in range(len(chunks)):
        for j in range(i + 1, len(chunks)):
            dists.append(hamming_distance(chunks[i], chunks[j]) / key_size)
    return sum(dists) / len(dists)
