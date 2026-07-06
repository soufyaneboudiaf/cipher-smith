"""Analyzer: auto-detect encoding, cipher types, and attempt decoding."""

import binascii
import re

from .encoding import detect_encoding, decode_base64, decode_hex
from .classical import caesar_bruteforce, is_mostly_alpha
from .xor import brute_single_byte_xor, find_repeating_key_xor
from .utils import score_text, chi_squared, has_common_words, is_printable


def detect_hash_type(s: str) -> list[str]:
    """Detect possible hash types based on length and character set."""
    s = s.strip().lower()
    length = len(s)
    is_hex = all(c in '0123456789abcdef' for c in s)
    if not is_hex:
        return []

    matches = []
    if length == 32:
        matches.append("MD5")
    if length == 40:
        matches.append("SHA1")
    if length == 56:
        matches.append("SHA224")
    if length == 64:
        matches.append("SHA256")
    if length == 96:
        matches.append("SHA384")
    if length == 128:
        matches.append("SHA512")
    if not matches:
        matches.append(f"Unknown hex hash ({length} hex chars)")
    return matches


def analyze(data: str, recursive: bool = True, max_depth: int = 5) -> list[dict]:
    """
    Analyze input string, try multiple decoding strategies, return scored results.

    Returns a list of dicts with keys: type, description, data, score
    """
    results = []
    seen = set()
    stack = [(data.strip(), "input", 0)]

    while stack:
        current, source, depth = stack.pop()

        if current in seen:
            continue
        seen.add(current)

        if not current:
            continue

        # If it looks like raw bytes in repr form, skip
        if all(c in '01' for c in current.replace(' ', '')) and len(current.replace(' ', '')) % 8 == 0:
            pass

        # Detect encoding types
        encodings = detect_encoding(current)
        for enc_name, decoded_bytes in encodings:
            try:
                decoded_text = decoded_bytes.decode('utf-8', errors='replace')
            except Exception:
                decoded_text = decoded_bytes.decode('latin-1')

            entry = {
                "type": "encoding",
                "description": f"Decoded as {enc_name}",
                "data": decoded_text,
                "raw": decoded_bytes,
                "score": score_text(decoded_text),
                "chi2": chi_squared(decoded_text),
            }
            results.append(entry)

            # Try XOR brute force on raw decoded bytes (handles hex-encoded XOR ciphertext)
            if len(decoded_bytes) <= 1024:
                # Single-byte XOR
                for key, decrypted, sc in brute_single_byte_xor(decoded_bytes):
                    if sc > 5:
                        results.append({
                            "type": "xor",
                            "description": f"Single-byte XOR key=0x{key:02x} on {enc_name} decoded",
                            "data": decrypted.decode('utf-8', errors='replace'),
                            "raw": decrypted,
                            "score": sc,
                            "chi2": chi_squared(decrypted.decode('utf-8', errors='replace')),
                        })

                # Repeating-key XOR (on non-printable decoded bytes, or complementary to single-byte)
                if len(decoded_bytes) >= 12 and not has_common_words(decoded_bytes.decode('latin-1', errors='replace'), threshold=1):
                    try:
                        rk_key, rk_plain = find_repeating_key_xor(decoded_bytes, max_key_size=12)
                        rk_text = rk_plain.decode('utf-8', errors='replace')
                        rk_sc = score_text(rk_text)
                        if rk_sc > 15:
                            results.append({
                                "type": "xor",
                                "description": f"Repeating-key XOR (key={rk_key.decode('latin-1', errors='replace')!r}) on {enc_name} decoded",
                                "data": rk_text,
                                "raw": rk_plain,
                                "score": rk_sc,
                                "chi2": chi_squared(rk_text),
                            })
                    except Exception:
                        pass

            if recursive and depth < max_depth and not has_common_words(decoded_text, threshold=3):
                stack.append((decoded_text, f"{enc_name}", depth + 1))

        # Detect hash
        if re.match(r'^[0-9a-fA-F]+$', current):
            hash_types = detect_hash_type(current)
            if hash_types:
                results.append({
                    "type": "hash",
                    "description": f"Possible hash: {', '.join(hash_types)}",
                    "data": current,
                    "raw": current.encode(),
                    "score": 0,
                    "chi2": float('inf'),
                })

        # Caesar brute force if mostly alphabetic
        if is_mostly_alpha(current, threshold=0.7):
            for shift, plaintext in caesar_bruteforce(current):
                sc = score_text(plaintext)
                if sc > 10:
                    results.append({
                        "type": "caesar",
                        "description": f"Caesar shift {shift}",
                        "data": plaintext,
                        "raw": plaintext.encode(),
                        "score": sc,
                        "chi2": chi_squared(plaintext),
                    })

        # Single-byte XOR brute force on raw bytes
        try:
            raw_bytes = current.encode('latin-1')
        except (UnicodeEncodeError, UnicodeDecodeError):
            raw_bytes = current.encode('utf-8', errors='replace')
        if is_printable(raw_bytes) and len(raw_bytes) <= 1024:
            for key, decrypted, sc in brute_single_byte_xor(raw_bytes):
                if sc > 5:
                    results.append({
                        "type": "xor",
                        "description": f"Single-byte XOR key=0x{key:02x} ('{chr(key) if 32 <= key <= 126 else '?'}')",
                        "data": decrypted.decode('utf-8', errors='replace'),
                        "raw": decrypted,
                        "score": sc,
                        "chi2": chi_squared(decrypted.decode('utf-8', errors='replace')),
                    })

    # Deduplicate by data content
    seen_data = set()
    unique = []
    for r in sorted(results, key=lambda x: x["score"], reverse=True):
        if r["data"] not in seen_data:
            seen_data.add(r["data"])
            unique.append(r)

    return unique
