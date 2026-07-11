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
from .substitution import solve_substitution, frequency_analysis
from .transposition import encrypt_columnar, decrypt_columnar, brute_columnar
from .prng import (
    crack_lcg, recover_lcg_modulus, recover_lcg_params, predict_lcg,
    MT19937, clone_mt19937, crack_mt19937_seed, mt19937_keystream,
    recover_lfsr, berlekamp_massey, predict_lfsr, lfsr_generate,
)
from .block_ciphers import (
    detect_block_size, detect_ecb, ecb_oracle_attack_v2,
    cbc_bit_flip, padding_oracle_attack, pad_pkcs7, unpad_pkcs7,
    ctr_nonce_reuse, crib_drag, ctr_nonce_reuse_full,
)
from .number_theory import (
    modinv, rsa_encrypt, rsa_decrypt,
    rsa_wiener_attack, rsa_small_e_attack,
    rsa_common_factor_attack, int_to_bytes, bytes_to_int,
    factorize, is_prime,
)
from .dsa_attack import recover_private_key_from_nonce_reuse, recover_private_key_from_multiple_sigs
from .gcm_forbidden import (
    recover_ghash_key, recover_keystream,
    decrypt_with_keystream, forge_tag,
)
from .utils import (
    score_text, chi_squared, has_common_words,
    ENGLISH_FREQ,
)
from .hash_ext import (
    md5, md5_pad, md5_extend,
    sha1, sha1_pad, sha1_extend,
    sha256, sha256_pad, sha256_extend,
)
from .dh_attacks import (
    bsgs, pohlig_hellman, small_subgroup_attack, check_dh_parameters,
)


# ── existing commands ──────────────────────────────────────────────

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


def cmd_dsa(args):
    try:
        d, k = recover_private_key_from_nonce_reuse(
            args.r, args.s1, args.s2, args.z1, args.z2, args.n
        )
        print(f"Private key d: {d}")
        print(f"         hex: {hex(d)}")
        print(f"Nonce k:      {k}")
        print(f"         hex: {hex(k)}")
    except Exception as e:
        print(f"Error: {e}")


def cmd_gcm(args):
    cts_bytes = [bytes.fromhex(ct) for ct in args.ciphertext]
    tags_bytes = [bytes.fromhex(tag) for tag in args.tag]
    aads_bytes = [bytes.fromhex(a) for a in args.aad] if args.aad else [b''] * len(cts_bytes)
    messages = list(zip(aads_bytes, cts_bytes, tags_bytes))
    cts = cts_bytes

    ks, h, ek_j0 = recover_keystream(messages)
    if h is not None:
        print(f"GHASH key H: {hex(h)}")
    else:
        print("Could not uniquely determine H (need 3+ messages).")

    if ks:
        pts = decrypt_with_keystream(cts, ks)
        for i, pt in enumerate(pts):
            print(f"Plaintext {i+1}: {pt.decode(errors='replace')}")
    else:
        print("Keystream recovery failed.")


# ── new commands ───────────────────────────────────────────────────

def cmd_substitution(args):
    key_str, plaintext, score_val = solve_substitution(args.text, args.iterations)
    key_display = ' '.join(
        f"{chr(ord('a')+i)}→{key_str[i]}"
        for i in range(26)
    )
    print(f"Score: {score_val:.2f}")
    print(f"Key:   {key_display}")
    print(f"Plain: {plaintext}")


def cmd_transposition(args):
    if args.action == "encrypt":
        print(encrypt_columnar(args.text, args.key))
    elif args.action == "decrypt":
        print(decrypt_columnar(args.text, args.key))
    elif args.action == "brute":
        results = brute_columnar(args.text, max_key_len=args.max_len)
        if results:
            print(f"{'Key':<10} {'Score':>7}  Plaintext")
            print("-" * 80)
            for key, plain, sc in results[:args.top]:
                print(f"{key:<10} {sc:>7.1f}  {plain[:80]}")
        else:
            print("No likely results.")


def cmd_lcg(args):
    states = [int(x.strip()) for x in args.states]
    result = crack_lcg(states)
    if result["status"] == "error":
        print(f"Error: {result['error']}")
        return
    print(f"Modulus (m):   {result['modulus']}")
    print(f"Multiplier (a): {result['multiplier']}")
    print(f"Increment (c):  {result['increment']}")
    print(f"Next 5: {', '.join(str(v) for v in result['next_values'])}")


def cmd_mt19937(args):
    if args.action == "clone":
        outputs = [int(x.strip()) for x in args.outputs]
        if len(outputs) < 624:
            print("Need at least 624 outputs.")
            return
        cloned = clone_mt19937(outputs[:624])
        next_vals = [cloned.rand() for _ in range(5)]
        for v in next_vals:
            print(v)
    elif args.action == "crack-seed":
        first = int(args.first)
        max_seed = int(args.max_seed)
        seed = crack_mt19937_seed(first, max_seed)
        if seed is not None:
            print(f"Seed: {seed}")
        else:
            print("Seed not found in range.")
    elif args.action == "keystream":
        seed = int(args.seed)
        length = int(args.length)
        ks = mt19937_keystream(seed, length)
        print(ks.hex())
    elif args.action == "simulate":
        seed = int(args.seed)
        count = int(args.count)
        mt = MT19937(seed)
        for i in range(count):
            print(f"[{i}] {mt.rand()}")


def cmd_lfsr(args):
    bits = [int(c) for c in args.bits if c in '01']
    if len(bits) < 32:
        print("Need at least 32 bits.")
        return
    max_len = min(len(bits) // 2, 32)
    result = recover_lfsr(bits, max_len)
    if result["status"] == "error":
        print(f"Error: {result['error']}")
        return
    print(f"Length: {result['length']}")
    print(f"Polynomial: {''.join(str(c) for c in result['polynomial'])}")
    print(f"Taps: {', '.join(str(t) for t in result['taps'])}")

    if args.predict and result.get("taps"):
        state = int(args.state, 2) if args.state else 0
        predicted = predict_lfsr(state, result["taps"], result["length"], 16)
        print(f"Next 16 bits: {''.join(str(b) for b in predicted)}")


def cmd_pkcs7(args):
    data = bytes.fromhex(args.data)
    if args.action == "pad":
        result = pad_pkcs7(data, args.block_size)
        print(result.hex())
    else:
        try:
            result = unpad_pkcs7(data)
            print(result.hex())
        except ValueError as e:
            print(f"Invalid padding: {e}")


def cmd_rsa(args):
    if args.action == "encrypt":
        m = int(args.message)
        c = rsa_encrypt(m, args.e, args.n)
        print(f"Ciphertext: {c}")
        print(f"Hex:        {int_to_bytes(c).hex()}")
    elif args.action == "decrypt":
        c = int(args.ciphertext)
        d = int(args.d)
        n = int(args.n)
        m = rsa_decrypt(c, d, n)
        m_bytes = int_to_bytes(m)
        print(f"Plaintext (int): {m}")
        print(f"Text:            {m_bytes.decode(errors='replace')}")
        print(f"Hex:             {m_bytes.hex()}")
    elif args.action == "wiener":
        e = int(args.e)
        n = int(args.n)
        d = rsa_wiener_attack(e, n)
        if d:
            print(f"Private key d: {d}")
            if args.ciphertext:
                c = int(args.ciphertext)
                m = rsa_decrypt(c, d, n)
                print(f"Decrypted: {int_to_bytes(m).decode(errors='replace')}")
        else:
            print("Wiener's attack failed (d not small enough).")
    elif args.action == "small-e":
        c = int(args.ciphertext)
        e = int(args.e)
        m = rsa_small_e_attack(c, e)
        if m is not None:
            print(f"Plaintext (int): {m}")
            print(f"Text:            {int_to_bytes(m).decode(errors='replace')}")
        else:
            print("Small e attack failed (m^e >= n).")
    elif args.action == "common-factor":
        n1 = int(args.n1)
        n2 = int(args.n2)
        e = int(args.e)
        c = int(args.ciphertext)
        which = int(args.which)
        m = rsa_common_factor_attack(n1, n2, e, c, which)
        if m is not None:
            print(f"Plaintext: {int_to_bytes(m).decode(errors='replace')}")
        else:
            print("No common factor found.")
    elif args.action == "factor":
        n = int(args.n)
        factors = factorize(n)
        if factors:
            for f in factors:
                prime = "prime" if is_prime(f) else "composite"
                print(f"{f} ({prime})")
    elif args.action == "modinv":
        a = int(args.a)
        m = int(args.m)
        inv = modinv(a, m)
        print(f"{a}⁻¹ mod {m} = {inv}")
        print(f"Check: ({a}×{inv}) mod {m} = {(a * inv) % m}")


def cmd_frequency(args):
    freq = frequency_analysis(args.text)
    sorted_freq = sorted(freq.items(), key=lambda x: x[1], reverse=True)
    print(f"{'Letter':>6} {'Observed':>9} {'Expected':>9} {'Diff':>7}")
    print("-" * 35)
    for letter, observed in sorted_freq:
        expected = ENGLISH_FREQ.get(letter, 0)
        diff = observed - expected
        print(f"{letter.upper():>6} {observed:>8.2f}% {expected:>8.2f}% {diff:>+7.2f}")

    letters_only = [c for c in args.text.lower() if c in string.ascii_lowercase]
    print(f"\nTotal letters: {len(letters_only)}")
    print(f"English fitness: {score_text(args.text):.2f}")
    print(f"Chi-squared: {chi_squared(args.text):.2f}")
    print(f"Common words: {'Yes' if has_common_words(args.text) else 'No'}")


def cmd_ctr_reuse(args):
    ct1 = bytes.fromhex(args.ct1)
    ct2 = bytes.fromhex(args.ct2)

    if args.word:
        results = crib_drag(ct1, ct2, args.word)
        if results:
            print(f"{'Pos':>5}  {'P1 guess':<40} {'P2 guess':<40}")
            print("-" * 90)
            for pos, p1, p2 in results[:args.top]:
                print(f"{pos:>5}  {p1:<40} {p2:<40}")
        else:
            print("No crib drag matches.")
    else:
        pts = ctr_nonce_reuse_full([ct1, ct2])
        for i, pt in enumerate(pts):
            print(f"Plaintext {i+1}: {pt.decode(errors='replace')}")


# ── hash extension commands ────────────────────────────────────────

def cmd_hash_ext(args):
    h = args.hash
    append = args.append
    length = args.length

    try:
        if args.algo == "md5":
            result = md5_extend(h, append, length)
        elif args.algo == "sha1":
            result = sha1_extend(h, append, length)
        elif args.algo == "sha256":
            result = sha256_extend(h, append, length)
        else:
            print(f"Unsupported algorithm: {args.algo}")
            return

        glue_len = len(md5_pad(length)) if args.algo == "md5" else (
            len(sha1_pad(length)) if args.algo == "sha1" else len(sha256_pad(length))
        )
        total = length + glue_len + len(append)

        print(f"Algorithm:       {args.algo.upper()}")
        print(f"Original hash:   {h}")
        print(f"Appended data:   {append}")
        print(f"Original length: {length} bytes")
        print(f"Glue padding:    {glue_len} bytes")
        print(f"Total new len:   {total} bytes")
        print(f"Extended hash:   {result}")

        if args.verify is not None:
            if isinstance(args.verify, str) and args.verify.startswith("0x"):
                args.verify = bytes.fromhex(args.verify[2:])
            elif isinstance(args.verify, str):
                args.verify = args.verify.encode()
            data = args.verify
            if args.algo == "md5":
                expected = md5(data)
                ok = expected == h.lower()
            elif args.algo == "sha1":
                expected = sha1(data)
                ok = expected == h.lower()
            elif args.algo == "sha256":
                expected = sha256(data)
                ok = expected == h.lower()
            print(f"Verify: original hash of {data!r} is {expected} — {'✓ match' if ok else '✗ MISMATCH'}")
    except Exception as e:
        print(f"Error: {e}")


def cmd_dh(args):
    try:
        if args.action == "bsgs":
            x = bsgs(args.g, args.h, args.p, args.n)
            if x is not None:
                print(f"Discrete log x = {x}")
                print(f"Check: {args.g}^{x} mod {args.p} = {pow(args.g, x, args.p)}")
            else:
                print("Not found (increase n or check inputs).")

        elif args.action == "pohlig-hellman":
            x = pohlig_hellman(args.g, args.h, args.p)
            if x is not None:
                print(f"Discrete log x = {x}")
                print(f"Check: {args.g}^{x} mod {args.p} = {pow(args.g, x, args.p)}")
            else:
                print("Pohlig-Hellman failed (p-1 may not have small factors).")

        elif args.action == "subgroup":
            x = small_subgroup_attack(args.pub, args.g, args.p, args.factor)
            if x is not None:
                print(f"Secret mod {args.factor} = {x}")
            else:
                print("Small subgroup attack failed.")

        elif args.action == "check-params":
            result = check_dh_parameters(args.p, args.g)
            print(f"p: {result['p']}")
            print(f"Bits: {result['bits']}")
            print(f"Is prime (likely): {result['is_prime']}")
            print(f"Is safe prime: {result['is_safe_prime']}")
            if result["g"] is not None:
                print(f"Generator g: {result['g']}")
            if result["small_factors_of_p_minus_1"]:
                factors = sorted(set(result["small_factors_of_p_minus_1"]))
                print(f"Small factors of p-1: {factors}")
            if result["subgroup_attacks"]:
                print("Subgroup attack feasibility:")
                for attack in result["subgroup_attacks"]:
                    print(f"  factor {attack['factor']}: max {attack['max_secret_bits']} bits, "
                          f"{'FEASIBLE' if attack['feasible'] else 'infeasible'}")
            if result["warnings"]:
                print("Warnings:")
                for w in result["warnings"]:
                    print(f"  • {w}")
    except Exception as e:
        print(f"Error: {e}")


# ── parser ─────────────────────────────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(
        prog="ciphersmith",
        description="CTF Cryptography Challenge Solver",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  ciphersmith encode base64 "hello world"
  ciphersmith decode hex 48656c6c6f
  ciphersmith caesar brute "Khoor Zruog"
  ciphersmith xor single --bruteforce "text"
  ciphersmith analyze "SGVsbG8="
  ciphersmith hash d41d8cd98f00b204e9800998ecf8427e
  ciphersmith substitution "K hoor" --iterations 5000
  ciphersmith transposition encrypt "hello" --key 321
  ciphersmith lcg 17 55 177 561 1793 5761
  ciphersmith mt19937 clone --outputs 1 2 3 ...
  ciphersmith lfsr 01001101 --predict
  ciphersmith pkcs7 pad 48656c6c6f
  ciphersmith rsa modinv --a 3 --m 13
  ciphersmith frequency "hello world"
  ciphersmith ctr-reuse ct1 ct2 --word "the "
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
    p.set_defaults(func=cmd_xor)

    # analyze
    p = sub.add_parser("analyze", help="Auto-detect and decode")
    p.add_argument("text", help="Text to analyze")
    p.add_argument("--no-recursive", action="store_true", help="Disable recursive decoding")
    p.add_argument("--max-depth", type=int, default=5, help="Max recursive depth (default: 5)")
    p.add_argument("--top", type=int, default=20, help="Number of top results to show (default: 20)")
    p.set_defaults(func=cmd_analyze)

    # hash-ext
    p = sub.add_parser("hash-ext", help="Hash length extension attack (MD5, SHA1, SHA256)")
    p.add_argument("algo", choices=["md5", "sha1", "sha256"])
    p.add_argument("hash", help="Known hash (hex)")
    p.add_argument("append", help="Data to append")
    p.add_argument("length", type=int, help="Byte length of (secret || original_message)")
    p.add_argument("--verify", help="Original data to verify known hash against")
    p.set_defaults(func=cmd_hash_ext)

    # dh
    p = sub.add_parser("dh", help="Diffie-Hellman attacks (BSGS, Pohlig-Hellman, subgroup, parameter check)")
    dh_sub = p.add_subparsers(dest="action", required=True)

    q = dh_sub.add_parser("bsgs", help="Baby-step giant-step discrete log")
    q.add_argument("g", type=int, help="Generator")
    q.add_argument("h", type=int, help="Result (g^x mod p)")
    q.add_argument("p", type=int, help="Modulus")
    q.add_argument("--n", type=int, help="Upper bound for x (default: p)")
    q.set_defaults(func=cmd_dh)

    q = dh_sub.add_parser("pohlig-hellman", help="Pohlig-Hellman DLP solver")
    q.add_argument("g", type=int, help="Generator")
    q.add_argument("h", type=int, help="Result (g^x mod p)")
    q.add_argument("p", type=int, help="Modulus")
    q.set_defaults(func=cmd_dh)

    q = dh_sub.add_parser("subgroup", help="Small subgroup attack")
    q.add_argument("pub", type=int, help="Received public key")
    q.add_argument("g", type=int, help="Generator")
    q.add_argument("p", type=int, help="Modulus")
    q.add_argument("factor", type=int, help="Small divisor of p-1")
    q.set_defaults(func=cmd_dh)

    q = dh_sub.add_parser("check-params", help="Analyze DH parameters for weaknesses")
    q.add_argument("p", type=int, help="Modulus")
    q.add_argument("--gen", type=int, dest="g", help="Generator (optional)")
    q.set_defaults(func=cmd_dh)

    # hash
    p = sub.add_parser("hash", help="Detect hash type by length/format")
    p.add_argument("text", help="Hash string to identify")
    p.set_defaults(func=cmd_hash)

    # substitution
    p = sub.add_parser("substitution", help="Solve monoalphabetic substitution cipher")
    p.add_argument("text", help="Ciphertext to solve")
    p.add_argument("--iterations", type=int, default=2000, help="Hill-climbing iterations")
    p.set_defaults(func=cmd_substitution)

    # transposition
    p = sub.add_parser("transposition", help="Columnar transposition cipher")
    p.add_argument("action", choices=["encrypt", "decrypt", "brute"])
    p.add_argument("text", help="Input text")
    p.add_argument("--key", help="Numeric key for encrypt/decrypt")
    p.add_argument("--max-len", type=int, default=8, help="Max key length for brute force")
    p.add_argument("--top", type=int, default=15, help="Top results for brute force")
    p.set_defaults(func=cmd_transposition)

    # lcg
    p = sub.add_parser("lcg", help="Crack LCG parameters from consecutive outputs")
    p.add_argument("states", nargs="+", help="Consecutive LCG state values")
    p.set_defaults(func=cmd_lcg)

    # mt19937
    p = sub.add_parser("mt19937", help="MT19937 Mersenne Twister predictor")
    p.add_argument("action", choices=["clone", "crack-seed", "keystream", "simulate"])
    p.add_argument("--outputs", nargs="+", help="624 outputs for clone")
    p.add_argument("--first", help="First output for seed cracking")
    p.add_argument("--max-seed", default="1000000", help="Max seed to try")
    p.add_argument("--seed", help="Seed value")
    p.add_argument("--length", default="32", help="Keystream length in bytes")
    p.add_argument("--count", default="10", help="Number of outputs to simulate")
    p.set_defaults(func=cmd_mt19937)

    # lfsr
    p = sub.add_parser("lfsr", help="Recover LFSR from output bits (Berlekamp-Massey)")
    p.add_argument("bits", help="Binary string of known bits")
    p.add_argument("--predict", action="store_true", help="Predict next bits")
    p.add_argument("--state", help="Current state as binary string")
    p.set_defaults(func=cmd_lfsr)

    # pkcs7
    p = sub.add_parser("pkcs7", help="PKCS#7 padding utilities")
    p.add_argument("action", choices=["pad", "unpad"])
    p.add_argument("data", help="Hex-encoded data")
    p.add_argument("--block-size", type=int, default=16, help="Block size for padding")
    p.set_defaults(func=cmd_pkcs7)

    # rsa
    p = sub.add_parser("rsa", help="RSA operations and attacks")
    p.add_argument("action", choices=[
        "encrypt", "decrypt", "wiener", "small-e",
        "common-factor", "factor", "modinv",
    ])
    p.add_argument("--e", help="Public exponent")
    p.add_argument("--n", help="Modulus")
    p.add_argument("--d", help="Private exponent")
    p.add_argument("--message", help="Plaintext (int) for encrypt")
    p.add_argument("--ciphertext", help="Ciphertext (int)")
    p.add_argument("--n1", help="First modulus for common-factor attack")
    p.add_argument("--n2", help="Second modulus for common-factor attack")
    p.add_argument("--which", default="1", help="Which modulus to decrypt (1 or 2)")
    p.add_argument("--a", help="Number for modular inverse")
    p.add_argument("--m", help="Modulus for modular inverse")
    p.set_defaults(func=cmd_rsa)

    # frequency
    p = sub.add_parser("frequency", help="Letter frequency analysis")
    p.add_argument("text", help="Text to analyze")
    p.set_defaults(func=cmd_frequency)

    # ctr-reuse
    p = sub.add_parser("ctr-reuse", help="CTR nonce reuse (crib dragging)")
    p.add_argument("ct1", help="First ciphertext (hex)")
    p.add_argument("ct2", help="Second ciphertext (hex)")
    p.add_argument("--word", help="Known word for crib dragging (e.g. 'the ')")
    p.add_argument("--top", type=int, default=20, help="Max results for crib drag")
    p.set_defaults(func=cmd_ctr_reuse)

    # dsa
    p = sub.add_parser("dsa", help="DSA/ECDSA nonce reuse attack")
    p.add_argument("--r", type=int, required=True, help="r component (same in both sigs)")
    p.add_argument("--s1", type=int, required=True, help="s from first signature")
    p.add_argument("--s2", type=int, required=True, help="s from second signature")
    p.add_argument("--z1", type=int, required=True, help="hash of first message")
    p.add_argument("--z2", type=int, required=True, help="hash of second message")
    p.add_argument("--n", type=int, required=True, help="subgroup order")
    p.set_defaults(func=cmd_dsa)

    # gcm
    p = sub.add_parser("gcm", help="GCM nonce reuse (forbidden attack)")
    p.add_argument("--aad", action="append", default=[], help="AAD in hex (repeat per message)")
    p.add_argument("--ct", dest="ciphertext", action="append", required=True,
                   help="Ciphertext in hex (repeat per message)")
    p.add_argument("--tag", action="append", required=True,
                   help="Tag in hex (repeat per message)")
    p.set_defaults(func=cmd_gcm)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
