"""Main CLI entry point for the CTF crypto tool."""

import argparse
import sys
import string

from .encoding import (
    encode_base64, decode_base64,
    encode_base32, decode_base32,
    encode_hex, decode_hex,
    encode_binary, decode_binary,
)
from .classical import (
    caesar_encrypt, caesar_decrypt, caesar_bruteforce,
    rot13, vigenere_encrypt, vigenere_decrypt, is_mostly_alpha,
)
from .xor import (
    xor_single_byte, xor_repeating,
    brute_single_byte_xor, find_repeating_key_xor,
)
from .analyzer import analyze, detect_hash_type
from .utils import score_text, chi_squared, has_common_words


def cmd_encode(args):
    data = args.text.encode() if isinstance(args.text, str) else args.text
    if args.type == "base64":
        print(encode_base64(data))
    elif args.type == "base32":
        print(encode_base32(data))
    elif args.type == "hex":
        print(encode_hex(data))
    elif args.type == "binary":
        print(encode_binary(data))


def cmd_decode(args):
    if args.type == "base64":
        print(decode_base64(args.text.strip()).decode(errors='replace'))
    elif args.type == "base32":
        print(decode_base32(args.text.strip()).decode(errors='replace'))
    elif args.type == "hex":
        r = decode_hex(args.text.strip())
        if args.raw:
            sys.stdout.buffer.write(r)
        else:
            print(r.decode(errors='replace'))
    elif args.type == "binary":
        print(decode_binary(args.text.strip()).decode(errors='replace'))


def cmd_caesar(args):
    if args.action == "encrypt":
        print(caesar_encrypt(args.text, args.shift))
    elif args.action == "decrypt":
        print(caesar_decrypt(args.text, args.shift))
    elif args.action == "brute":
        for shift, plain in caesar_bruteforce(args.text):
            sc = score_text(plain)
            flag = " ***" if (has_common_words(plain) or sc > 50) else ""
            print(f"Shift {shift:2d} (score={sc:.1f}){flag}: {plain}")


def cmd_rot13(args):
    print(rot13(args.text))


def cmd_vigenere(args):
    if args.action == "encrypt":
        print(vigenere_encrypt(args.text, args.key))
    else:
        print(vigenere_decrypt(args.text, args.key))


def _parse_key_byte(key_str: str) -> int:
    key_str = key_str.strip()
    if key_str.startswith("0x"):
        return int(key_str, 16)
    return int(key_str) % 256


def cmd_xor(args):
    data = args.data.encode() if isinstance(args.data, str) else args.data

    if args.mode == "single":
        if args.key is not None:
            key = _parse_key_byte(args.key)
            result = xor_single_byte(data, key)
            print(result.decode(errors='replace'))
        else:
            for key, decrypted, sc in brute_single_byte_xor(data):
                flag = " ***" if (has_common_words(decrypted.decode(errors='replace')) or sc > 50) else ""
                print(f"Key 0x{key:02x} ({chr(key) if 32 <= key <= 126 else '?'}) score={sc:.1f}{flag}: {decrypted.decode(errors='replace')}")
    elif args.mode == "repeating":
        if args.key:
            key_bytes = args.key.encode() if isinstance(args.key, str) else args.key
            result = xor_repeating(data, key_bytes)
            print(result.decode(errors='replace'))
        else:
            key, plain = find_repeating_key_xor(data)
            print(f"Detected key ({len(key)} bytes): {key}")
            print(f"Hex: {key.hex()}")
            print(f"Plaintext: {plain.decode(errors='replace')}")


def cmd_analyze(args):
    results = analyze(args.text, recursive=not args.no_recursive, max_depth=args.max_depth)
    if not results:
        print("No decodings found.")
        return

    print(f"{'Score':>6} {'Chi2':>8} {'Type':<12} {'Description':<30} Sample")
    print("-" * 100)
    for r in results[:args.top]:
        sample = r["data"][:60].replace('\n', ' ')
        print(f"{r['score']:>6.1f} {r['chi2']:>8.1f} {r['type']:<12} {r['description']:<30} {sample}")


def cmd_hash(args):
    results = detect_hash_type(args.text.strip())
    if results:
        for h in results:
            print(h)
    else:
        print("Not a recognized hash format.")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ctf-crypto",
        description="CTF Cryptography Challenge Solver",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  ctf-crypto encode base64 "hello world"
  ctf-crypto decode hex 48656c6c6f
  ctf-crypto caesar brute "Khoor Zruog"
  ctf-crypto xor single --bruteforce "text"
  ctf-crypto analyze "SGVsbG8="
  ctf-crypto hash d41d8cd98f00b204e9800998ecf8427e
        """,
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # encode
    p = sub.add_parser("encode", help="Encode text to various formats")
    p.add_argument("type", choices=["base64", "base32", "hex", "binary"])
    p.add_argument("text", help="Text to encode")
    p.set_defaults(func=cmd_encode)

    # decode
    p = sub.add_parser("decode", help="Decode various formats to text")
    p.add_argument("type", choices=["base64", "base32", "hex", "binary"])
    p.add_argument("text", help="Text to decode")
    p.add_argument("--raw", action="store_true", help="Output raw bytes (for hex)")
    p.set_defaults(func=cmd_decode)

    # caesar
    p = sub.add_parser("caesar", help="Caesar cipher operations")
    p.add_argument("action", choices=["encrypt", "decrypt", "brute"])
    p.add_argument("text", help="Input text")
    p.add_argument("--shift", type=int, default=3, help="Shift value (default: 3)")
    p.set_defaults(func=cmd_caesar)

    # rot13
    p = sub.add_parser("rot13", help="ROT13 cipher")
    p.add_argument("text", help="Input text")
    p.set_defaults(func=cmd_rot13)

    # vigenere
    p = sub.add_parser("vigenere", help="Vigenère cipher")
    p.add_argument("action", choices=["encrypt", "decrypt"])
    p.add_argument("text", help="Input text")
    p.add_argument("-k", "--key", required=True, help="Cipher key")
    p.set_defaults(func=cmd_vigenere)

    # xor
    p = sub.add_parser("xor", help="XOR operations")
    p.add_argument("mode", choices=["single", "repeating"])
    p.add_argument("data", help="Data to XOR (as text)")
    p.add_argument("--key", help="XOR key (hex for single byte, text for repeating)")
    p.add_argument("--bruteforce", action="store_true", help="Bruteforce single-byte key")
    p.set_defaults(func=cmd_xor)

    # analyze
    p = sub.add_parser("analyze", help="Auto-detect and decode")
    p.add_argument("text", help="Text to analyze")
    p.add_argument("--no-recursive", action="store_true", help="Disable recursive decoding")
    p.add_argument("--max-depth", type=int, default=5, help="Max recursive depth (default: 5)")
    p.add_argument("--top", type=int, default=20, help="Number of top results to show (default: 20)")
    p.set_defaults(func=cmd_analyze)

    # hash
    p = sub.add_parser("hash", help="Detect hash type by length/format")
    p.add_argument("text", help="Hash string to identify")
    p.set_defaults(func=cmd_hash)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
