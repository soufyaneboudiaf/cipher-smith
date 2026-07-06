"""Encoding/decoding utilities: Base64, Base32, Hex, Binary."""

import base64
import binascii


def encode_base64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def decode_base64(s: str) -> bytes:
    return base64.b64decode(s)


def encode_base32(data: bytes) -> str:
    return base64.b32encode(data).decode()


def decode_base32(s: str) -> bytes:
    return base64.b32decode(s)


def encode_hex(data: bytes) -> str:
    return data.hex()


def decode_hex(s: str) -> bytes:
    return bytes.fromhex(s)


def encode_binary(data: bytes) -> str:
    return ''.join(format(b, '08b') for b in data)


def decode_binary(s: str) -> bytes:
    s = s.replace(' ', '')
    if len(s) % 8 != 0:
        raise ValueError("Binary string length must be a multiple of 8")
    return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))


def detect_encoding(s: str) -> list[tuple[str, bytes | None]]:
    """Detect possible encodings and return decoded results."""
    results = []
    s_stripped = s.strip()

    # Try Base64
    try:
        decoded = decode_base64(s_stripped)
        results.append(("base64", decoded))
    except Exception:
        pass

    # Try Base32
    try:
        decoded = decode_base32(s_stripped.upper())
        results.append(("base32", decoded))
    except Exception:
        pass

    # Try Hex
    try:
        decoded = decode_hex(s_stripped)
        results.append(("hex", decoded))
    except Exception:
        pass

    # Try Binary
    cleaned = s_stripped.replace(' ', '')
    if all(c in '01' for c in cleaned) and len(cleaned) % 8 == 0:
        try:
            decoded = decode_binary(cleaned)
            results.append(("binary", decoded))
        except Exception:
            pass

    return results
