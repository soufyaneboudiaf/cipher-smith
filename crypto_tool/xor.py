"""XOR operations: single-byte brute force, repeating-key XOR."""

from .utils import score_xor_text, is_printable, hamming_normalized


def xor_single_byte(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


def xor_repeating(data: bytes, key: bytes) -> bytes:
    return bytes(data[i] ^ key[i % len(key)] for i in range(len(data)))


def brute_single_byte_xor(data: bytes) -> list[tuple[int, bytes, float]]:
    """Try all 256 single-byte keys, return scored results sorted by likelihood."""
    results = []
    for key in range(256):
        decrypted = xor_single_byte(data, key)
        if is_printable(decrypted):
            try:
                text = decrypted.decode('utf-8', errors='replace')
                score = score_xor_text(text)
                if score > 0:
                    results.append((key, decrypted, score))
            except Exception:
                pass
    results.sort(key=lambda x: x[2], reverse=True)
    return results


def find_repeating_key_xor(data: bytes, max_key_size: int = 40) -> tuple[bytes, bytes]:
    """Attempt to crack repeating-key XOR. Returns (key, plaintext)."""
    from .utils import score_xor_text

    if len(data) < 4 * max_key_size:
        max_key_size = len(data) // 4

    distances = []
    for key_size in range(2, min(max_key_size, len(data) // 4) + 1):
        dist = hamming_normalized(data, key_size)
        distances.append((key_size, dist))
    distances.sort(key=lambda x: x[1])

    # Try top 3 key sizes, pick the one that produces the best plaintext
    best_key = b''
    best_plain = b''
    best_score = -999

    for trial_key_size, _ in distances[:3]:
        key = bytearray()
        for i in range(trial_key_size):
            block = data[i::trial_key_size]
            candidates = brute_single_byte_xor(block)
            if candidates:
                key.append(candidates[0][0])
            else:
                key.append(0)

        plain = xor_repeating(data, bytes(key))
        try:
            sc = score_xor_text(plain.decode('utf-8', errors='replace'))
        except Exception:
            sc = -999

        if sc > best_score:
            best_score = sc
            best_key = bytes(key)
            best_plain = plain

    return best_key, best_plain
