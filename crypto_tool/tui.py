"""Modern TUI for CTF Crypto Toolkit — arrow-key driven, soundcli-style."""

import sys
import os
import string

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, IntPrompt
from rich.text import Text
from rich import box
from rich.progress import Progress, SpinnerColumn, TextColumn

from .encoding import (
    encode_base64, decode_base64,
    encode_base32, decode_base32,
    encode_hex, decode_hex,
    encode_binary, decode_binary,
    detect_encoding,
)
from .classical import (
    caesar_encrypt, caesar_decrypt, caesar_bruteforce,
    rot13, vigenere_encrypt, vigenere_decrypt,
)
from .xor import (
    xor_single_byte, xor_repeating,
    brute_single_byte_xor, find_repeating_key_xor,
)
from .analyzer import analyze, detect_hash_type
from .number_theory import (
    modinv, rsa_encrypt, rsa_decrypt,
    rsa_wiener_attack, rsa_small_e_attack,
    rsa_common_factor_attack, int_to_bytes, bytes_to_int,
    factorize, is_prime,
)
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
from .dsa_attack import (
    recover_k_from_nonce_reuse,
    recover_private_key_from_nonce_reuse,
    recover_private_key_from_multiple_sigs,
)
from .gcm_forbidden import (
    recover_ghash_key, recover_keystream,
    decrypt_with_keystream, forge_tag, ghash,
)
from .utils import (
    score_text, chi_squared, has_common_words,
    is_printable, ENGLISH_FREQ,
)
from .hash_ext import (
    md5_extend, sha1_extend, sha256_extend,
    md5_pad, sha1_pad, sha256_pad,
)
from .dh_attacks import (
    bsgs, pohlig_hellman, small_subgroup_attack, check_dh_parameters,
    find_small_factors,
)
from .select_menu import select, select_sub

console = Console()




def clear():
    console.clear()


def show_banner():
    clear()
    console.print()
    console.print(Panel(
        "[bold cyan]CipherSmith[/bold cyan]  [bold magenta]v2.0[/bold magenta]\n"
        "[dim]🔐  cryptography challenge toolkit  🔐[/dim]",
        subtitle="[dim]Encoding · Classical · XOR · RSA · Analyzer · PRNG · Block Ciphers[/dim]",
        border_style="bright_blue",
        padding=(1, 2),
    ))
    console.print()


def _drain_stdin():
    """Drain any leftover bytes from stdin (non-blocking)."""
    import select as sel
    while sel.select([sys.stdin], [], [], 0)[0]:
        os.read(sys.stdin.fileno(), 1)


def wait(msg: str = "Press any key to continue..."):
    console.print(f"\n[dim]{msg}[/dim]", end="")
    with raw_mode():
        fd = sys.stdin.fileno()
        b = os.read(fd, 1)
        if b == b'\x1b':
            import select as sel
            if sel.select([sys.stdin], [], [], 0.1)[0]:
                os.read(fd, 2)
    _drain_stdin()


def raw_mode():
    import contextlib, termios, tty

    @contextlib.contextmanager
    def _raw():
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            yield
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    return _raw()


def show_panel(title: str, content: str, style: str = "cyan"):
    console.print(Panel(content, title=title, border_style=style))
    wait()


def show_table(title: str, columns: list, rows: list):
    table = Table(title=title, box=box.HEAVY_EDGE)
    for col in columns:
        table.add_column(col["name"], style=col.get("style", "white"), justify=col.get("justify", "left"))
    for row in rows:
        table.add_row(*row)
    console.print(table)
    wait()


# ============================================================
# MAIN MENU
# ============================================================

def main_menu_loop():
    while True:
        show_banner()

        choice = select(
            "MAIN MENU",
            [
                ("1", "📦 Encoding / Decoding", "Base64, Base32, Hex, Binary"),
                ("2", "🔑 Classical Ciphers", "Caesar, ROT13, Vigenère"),
                ("3", "🔄 XOR Operations", "Single-byte, Repeating-key"),
                ("4", "🔎 Auto Analyzer", "Detect & decode automatically"),
                ("5", "🧮 Hash Identifier", "Identify hash type by format"),
                ("6", "🔢 Number Theory / RSA", "RSA attacks, factorization"),
                ("7", "📊 Frequency Analysis", "Letter frequency distribution"),
                ("8", "🔤 Substitution Solver", "Auto-crack substitution ciphers"),
                ("9", "📋 Columnar Transposition", "Encrypt, decrypt, brute force"),
                ("A", "🔢 LCG Cracker", "Recover LCG parameters from observed outputs"),
                ("B", "🎰 MT19937 Predictor", "Clone Mersenne Twister from 624 outputs"),
                ("C", "📟 LFSR / Berlekamp-Massey", "Recover LFSR from output bits"),
                ("D", "🧱 Block Cipher Attacks", "ECB oracle, CBC bit-flip, padding oracle, CTR nonce reuse"),
                ("E", "📝 DSA/ECDSA Nonce Reuse", "Recover private key from same-k signatures"),
                ("F", "🔐 GCM Forbidden Attack", "Recover key/plaintext from reused nonce"),
                ("G", "🔗 Hash Length Extension", "MD5/SHA1/SHA256 length extension attack"),
                ("H", "🔐 Diffie-Hellman Attacks", "BSGS, Pohlig-Hellman, small subgroup, parameter check"),
                ("0", "🚪 Exit", "Quit the toolkit"),
            ],
            footer="↑↓ Navigate  ↵ Select  q Quit",
        )

        if choice == "" or choice == "0":
            clear()
            console.print("\n[bold cyan]Thanks for using CipherSmith! 🚀[/bold cyan]")
            break
        elif choice == "1":
            menu_encoding()
        elif choice == "2":
            menu_classical()
        elif choice == "3":
            menu_xor()
        elif choice == "4":
            menu_analyze()
        elif choice == "5":
            menu_hash()
        elif choice == "6":
            menu_rsa()
        elif choice == "7":
            menu_frequency()
        elif choice == "8":
            menu_substitution()
        elif choice == "9":
            menu_transposition()
        elif choice == "A":
            menu_lcg()
        elif choice == "B":
            menu_mt19937()
        elif choice == "C":
            menu_lfsr()
        elif choice == "D":
            menu_block_ciphers()
        elif choice == "E":
            menu_dsa_attack()
        elif choice == "F":
            menu_gcm_forbidden()
        elif choice == "G":
            menu_hash_ext()
        elif choice == "H":
            menu_dh()


# ============================================================
# 1. ENCODING / DECODING
# ============================================================

def menu_encoding():
    while True:
        clear()
        choice = select_sub(
            "📦 Encoding / Decoding",
            [
                ("1", "Encode to Base64"),
                ("2", "Decode from Base64"),
                ("3", "Encode to Base32"),
                ("4", "Decode from Base32"),
                ("5", "Encode to Hex"),
                ("6", "Decode from Hex"),
                ("7", "Encode to Binary"),
                ("8", "Decode from Binary"),
                ("9", "Auto-detect encoding type"),
                ("b", "← Back"),
            ],
            footer="↑↓ Navigate  ↵ Select  Esc/b Back",
        )

        if choice in ("", "b"):
            break

        text = Prompt.ask("[bold]Enter text[/bold]")
        try:
            if choice == "1":
                r = encode_base64(text.encode())
                show_panel("Base64 Encoded", r, "green")
            elif choice == "2":
                r = decode_base64(text.strip()).decode(errors='replace')
                show_panel("Base64 Decoded", r, "green")
            elif choice == "3":
                r = encode_base32(text.encode())
                show_panel("Base32 Encoded", r, "green")
            elif choice == "4":
                r = decode_base32(text.strip()).decode(errors='replace')
                show_panel("Base32 Decoded", r, "green")
            elif choice == "5":
                r = encode_hex(text.encode())
                show_panel("Hex Encoded", r, "green")
            elif choice == "6":
                r = decode_hex(text.strip()).decode(errors='replace')
                show_panel("Hex Decoded", r, "green")
            elif choice == "7":
                r = encode_binary(text.encode())
                show_panel("Binary Encoded", r, "green")
            elif choice == "8":
                r = decode_binary(text.strip()).decode(errors='replace')
                show_panel("Binary Decoded", r, "green")
            elif choice == "9":
                detections = detect_encoding(text.strip())
                if detections:
                    rows = [[t, d.decode(errors='replace')[:80]] for t, d in detections]
                    show_table("Detected Encodings",
                        [{"name": "Type", "style": "cyan"}, {"name": "Decoded", "style": "green"}],
                        rows)
                else:
                    console.print("[yellow]No known encoding detected.[/yellow]")
                    wait()
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            wait()


# ============================================================
# 2. CLASSICAL CIPHERS
# ============================================================

def menu_classical():
    while True:
        clear()
        choice = select_sub(
            "🔑 Classical Ciphers",
            [
                ("1", "Caesar Encrypt"),
                ("2", "Caesar Decrypt"),
                ("3", "Caesar Brute Force (scored)"),
                ("4", "ROT13"),
                ("5", "Vigenère Encrypt"),
                ("6", "Vigenère Decrypt"),
                ("b", "← Back"),
            ],
            footer="↑↓ Navigate  ↵ Select  Esc/b Back",
        )

        if choice in ("", "b"):
            break

        text = Prompt.ask("[bold]Enter text[/bold]")
        try:
            if choice == "1":
                shift = IntPrompt.ask("[bold]Shift[/bold]", default=3)
                show_panel(f"Caesar Encrypted (shift={shift})", caesar_encrypt(text, shift), "yellow")
            elif choice == "2":
                shift = IntPrompt.ask("[bold]Shift[/bold]", default=3)
                show_panel(f"Caesar Decrypted (shift={shift})", caesar_decrypt(text, shift), "yellow")
            elif choice == "3":
                rows = []
                for shift, plain in caesar_bruteforce(text):
                    sc = score_text(plain)
                    flag = "✓" if has_common_words(plain) or sc > 50 else ""
                    rows.append([str(shift), f"{sc:.1f}", plain[:80], flag])
                show_table("Caesar Brute Force Results",
                    [{"name": "Shift", "style": "cyan", "justify": "right"},
                     {"name": "Score", "style": "green", "justify": "right"},
                     {"name": "Plaintext", "style": "white"},
                     {"name": "", "style": "bold red"}],
                    rows)
            elif choice == "4":
                show_panel("ROT13 Result", rot13(text), "yellow")
            elif choice == "5":
                key = Prompt.ask("[bold]Key[/bold]")
                show_panel("Vigenère Encrypted", vigenere_encrypt(text, key), "yellow")
            elif choice == "6":
                key = Prompt.ask("[bold]Key[/bold]")
                show_panel("Vigenère Decrypted", vigenere_decrypt(text, key), "yellow")
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            wait()


# ============================================================
# 3. XOR OPERATIONS
# ============================================================

def menu_xor():
    while True:
        clear()
        choice = select_sub(
            "🔄 XOR Operations",
            [
                ("1", "Single-byte XOR encrypt"),
                ("2", "Single-byte XOR brute force"),
                ("3", "Repeating-key XOR encrypt"),
                ("4", "Repeating-key XOR crack"),
                ("b", "← Back"),
            ],
            footer="↑↓ Navigate  ↵ Select  Esc/b Back",
        )

        if choice in ("", "b"):
            break

        try:
            if choice in ("1", "2"):
                data = Prompt.ask("[bold]Enter data (text)[/bold]").encode()
                if choice == "1":
                    key_input = Prompt.ask("[bold]Key (0-255, or hex like 0x2a)[/bold]")
                    key = int(key_input, 16) if key_input.startswith("0x") else int(key_input) % 256
                    result = xor_single_byte(data, key)
                    show_panel("XOR Result",
                        f"[green]Raw:[/green] {result.decode(errors='replace')}\n[green]Hex:[/green] {result.hex()}",
                        "magenta")
                else:
                    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
                        p.add_task(description="Brute forcing all 256 keys...", total=None)
                        results = brute_single_byte_xor(data)
                    if results:
                        rows = []
                        for key, decrypted, sc in results[:20]:
                            ch = chr(key) if 32 <= key <= 126 else "?"
                            flag = "✓" if sc > 50 or has_common_words(decrypted.decode(errors='replace')) else ""
                            rows.append([f"0x{key:02x}", ch, f"{sc:.1f}", decrypted.decode(errors='replace')[:80], flag])
                        show_table("Single-byte XOR Brute Force",
                            [{"name": "Key", "style": "cyan", "justify": "right"},
                             {"name": "", "style": "yellow"},
                             {"name": "Score", "style": "green", "justify": "right"},
                             {"name": "Plaintext", "style": "white"},
                             {"name": "", "style": "bold red"}],
                            rows)
                    else:
                        console.print("[yellow]No printable results.[/yellow]")
                        wait()

            elif choice in ("3", "4"):
                data_input = Prompt.ask("[bold]Enter data (text)[/bold]")
                if Prompt.ask("[dim]Hex-encoded input?[/dim]", choices=["y", "n"], default="n") == "y":
                    data = bytes.fromhex(data_input.strip())
                else:
                    data = data_input.encode()

                if choice == "3":
                    key = Prompt.ask("[bold]Key[/bold]").encode()
                    result = xor_repeating(data, key)
                    show_panel("Repeating-key XOR Result",
                        f"[green]Hex:[/green] {result.hex()}\n[green]Raw:[/green] {result.decode(errors='replace')}",
                        "magenta")
                else:
                    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
                        p.add_task(description="Cracking repeating-key XOR...", total=None)
                        key, plain = find_repeating_key_xor(data)
                    show_panel("Repeating-key XOR Cracked",
                        f"[bold green]Detected Key ({len(key)} bytes):[/bold green] {key.decode(errors='replace')}\n"
                        f"[green]Key Hex:[/green] {key.hex()}\n"
                        f"[green]Plaintext:[/green]\n{plain.decode(errors='replace')}",
                        "magenta")
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            wait()


# ============================================================
# 4. AUTO ANALYZER
# ============================================================

def menu_analyze():
    clear()
    console.print(Panel(
        "The analyzer automatically:\n"
        "  • Detects encoding (Base64, Base32, Hex, Binary)\n"
        "  • Recursively decodes until plaintext\n"
        "  • Tries Caesar brute force\n"
        "  • Brute forces single-byte XOR\n"
        "  • Scores & ranks results by English fitness",
        title="🔎 Auto Analyzer",
        border_style="blue",
    ))
    text = Prompt.ask("\n[bold]Enter text to analyze[/bold]")

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
        p.add_task(description="Analyzing...", total=None)
        results = analyze(text)

    if not results:
        console.print("[yellow]No decodings found.[/yellow]")
    else:
        rows = []
        for r in results[:15]:
            chi2_str = f"{r['chi2']:.1f}" if r["chi2"] != float('inf') else "∞"
            flag = "✓" if r["score"] > 50 and has_common_words(r["data"]) else ""
            rows.append([
                f"{r['score']:.1f}",
                chi2_str,
                r["type"],
                r["description"][:30],
                r["data"][:80].replace('\n', '↵'),
                flag,
            ])
        show_table("Analysis Results",
            [{"name": "Score", "style": "green", "justify": "right"},
             {"name": "Chi²", "style": "dim", "justify": "right"},
             {"name": "Type", "style": "cyan"},
             {"name": "Method", "style": "yellow"},
             {"name": "Result", "style": "white"},
             {"name": "", "style": "bold red"}],
            rows)
    wait()


# ============================================================
# 5. HASH IDENTIFIER
# ============================================================

def menu_hash():
    clear()
    text = Prompt.ask("[bold]Enter hash string[/bold]")
    results = detect_hash_type(text.strip())
    if results:
        show_table("Hash Identification",
            [{"name": "Property", "style": "cyan"}, {"name": "Value", "style": "green"}],
            [
                ["Hash", text.strip()],
                ["Length", str(len(text.strip()))],
                ["Format", "Hex" if all(c in '0123456789abcdef' for c in text.strip().lower()) else "Unknown"],
                ["Type", ", ".join(results)],
            ])
    else:
        console.print("[yellow]Not a recognized hex hash.[/yellow]")
        wait()


# ============================================================
# 6. NUMBER THEORY / RSA
# ============================================================

def menu_rsa():
    while True:
        clear()
        choice = select_sub(
            "🔢 Number Theory / RSA",
            [
                ("1", "RSA Encrypt"),
                ("2", "RSA Decrypt (with d)"),
                ("3", "Wiener's Attack (small d)"),
                ("4", "Small e Attack (e=3,5)"),
                ("5", "Common Factor Attack"),
                ("6", "Factorize number"),
                ("7", "Modular Inverse"),
                ("b", "← Back"),
            ],
            footer="↑↓ Navigate  ↵ Select  Esc/b Back",
        )

        if choice in ("", "b"):
            break

        try:
            if choice == "1":
                m = int(Prompt.ask("[bold]Message (int)[/bold]"))
                e = int(Prompt.ask("[bold]Public exponent e[/bold]"))
                n = int(Prompt.ask("[bold]Modulus n[/bold]"))
                c = rsa_encrypt(m, e, n)
                show_panel("RSA Encryption",
                    f"[green]Ciphertext:[/green] {c}\n[green]Hex:[/green] {int_to_bytes(c).hex()}", "red")
            elif choice == "2":
                c = int(Prompt.ask("[bold]Ciphertext (int)[/bold]"))
                d = int(Prompt.ask("[bold]Private exponent d[/bold]"))
                n = int(Prompt.ask("[bold]Modulus n[/bold]"))
                m = rsa_decrypt(c, d, n)
                m_bytes = int_to_bytes(m)
                text = m_bytes.decode(errors='replace')
                show_panel("RSA Decryption",
                    f"[green]Plaintext (int):[/green] {m}\n[green]Plaintext:[/green] {text}\n[green]Hex:[/green] {m_bytes.hex()}", "red")
            elif choice == "3":
                e = int(Prompt.ask("[bold]Public exponent e[/bold]"))
                n = int(Prompt.ask("[bold]Modulus n[/bold]"))
                c_input = Prompt.ask("[bold]Ciphertext (int, optional)[/bold]", default="")
                with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
                    p.add_task(description="Running Wiener's attack...", total=None)
                    d = rsa_wiener_attack(e, n)
                if d:
                    result = f"[green]Private key d found:[/green] {d}"
                    if c_input:
                        c = int(c_input)
                        m = rsa_decrypt(c, d, n)
                        result += f"\n[green]Decrypted:[/green] {int_to_bytes(m).decode(errors='replace')}"
                    show_panel("Wiener's Attack", result, "red")
                else:
                    console.print("[yellow]Wiener's attack failed (d not small enough).[/yellow]")
                    wait()
            elif choice == "4":
                c = int(Prompt.ask("[bold]Ciphertext (int)[/bold]"))
                e = int(Prompt.ask("[bold]Public exponent e[/bold]", default="3"))
                m = rsa_small_e_attack(c, e)
                if m is not None:
                    show_panel("Small e Attack",
                        f"[green]Plaintext (int):[/green] {m}\n[green]Plaintext:[/green] {int_to_bytes(m).decode(errors='replace')}", "red")
                else:
                    console.print("[yellow]Small e attack failed (m^e ≥ n).[/yellow]")
                    wait()
            elif choice == "5":
                n1 = int(Prompt.ask("[bold]Modulus n1[/bold]"))
                n2 = int(Prompt.ask("[bold]Modulus n2[/bold]"))
                e = int(Prompt.ask("[bold]Public exponent e[/bold]"))
                c = int(Prompt.ask("[bold]Ciphertext (int)[/bold]"))
                which = IntPrompt.ask("[bold]Which modulus? (1 or 2)[/bold]", default=1)
                m = rsa_common_factor_attack(n1, n2, e, c, which)
                if m is not None:
                    show_panel("Common Factor Attack",
                        f"[green]Plaintext:[/green] {int_to_bytes(m).decode(errors='replace')}", "red")
                else:
                    console.print("[yellow]No common factor found.[/yellow]")
                    wait()
            elif choice == "6":
                n = int(Prompt.ask("[bold]Number to factor[/bold]"))
                with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
                    p.add_task(description="Factoring...", total=None)
                    factors = factorize(n)
                if factors:
                    rows = [[str(f), "✓" if is_prime(f) else "✗"] for f in factors]
                    show_table("Factorization",
                        [{"name": "Factor", "style": "cyan"}, {"name": "Prime?", "style": "green"}],
                        rows)
            elif choice == "7":
                a = int(Prompt.ask("[bold]Number a[/bold]"))
                m = int(Prompt.ask("[bold]Modulus m[/bold]"))
                inv = modinv(a, m)
                show_panel("Modular Inverse",
                    f"[green]{a}⁻¹ mod {m} = {inv}[/green]\nCheck: ({a}×{inv}) mod {m} = {(a*inv)%m}", "red")
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            wait()


# ============================================================
# 7. FREQUENCY ANALYSIS
# ============================================================

def menu_frequency():
    clear()
    text = Prompt.ask("[bold]Enter text to analyze[/bold]")
    freq = frequency_analysis(text)
    sorted_freq = sorted(freq.items(), key=lambda x: x[1], reverse=True)

    rows = []
    for letter, observed in sorted_freq:
        expected = ENGLISH_FREQ.get(letter, 0)
        bar = "█" * min(int(observed / 2), 30)
        rows.append([
            letter.upper(),
            f"{observed:.2f}",
            f"{expected:.2f}",
            f"{observed-expected:+.2f}",
            bar,
        ])

    show_table("Letter Frequency Analysis",
        [{"name": "Letter", "style": "cyan bold"},
         {"name": "Observed %", "style": "green", "justify": "right"},
         {"name": "Expected %", "style": "dim", "justify": "right"},
         {"name": "Diff", "style": "yellow", "justify": "right"},
         {"name": "Bar", "style": "white"}],
        rows)

    letters_only = [c for c in text.lower() if c in string.ascii_lowercase]
    console.print(Panel(
        f"[bold]Total letters:[/bold] {len(letters_only)}\n"
        f"[bold]English fitness:[/bold] {score_text(text):.2f}\n"
        f"[bold]Chi-squared:[/bold] {chi_squared(text):.2f}  (lower = better)\n"
        f"[bold]Common words:[/bold] {'✓ Yes' if has_common_words(text) else '✗ No'}",
        title="Summary",
        border_style="blue",
    ))
    wait()


# ============================================================
# 8. SUBSTITUTION SOLVER
# ============================================================

def menu_substitution():
    clear()
    console.print(Panel(
        "Solves monoalphabetic substitution ciphers\n"
        "using frequency analysis + hill climbing.",
        title="🔤 Substitution Solver",
        border_style="blue",
    ))
    text = Prompt.ask("[bold]Enter ciphertext[/bold]")
    iterations = IntPrompt.ask("[bold]Iterations[/bold]", default=2000)

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
        p.add_task(description="Solving...", total=None)
        key_string, plaintext, score_val = solve_substitution(text, iterations)

    key_display = ' '.join(
        f"{chr(ord('a')+i)}→{key_string[i]}"
        for i in range(26)
    )
    console.print(Panel(
        f"[bold green]Best score:[/bold green] {score_val:.2f}\n\n"
        f"[bold]Key:[/bold]\n[dim]{key_display}[/dim]\n\n"
        f"[bold]Plaintext:[/bold]\n{plaintext}",
        title="Substitution Result",
        border_style="green",
    ))
    if score_val < 30:
        console.print("[yellow]Low score. Try more iterations.[/yellow]")
    wait()


# ============================================================
# 9. COLUMNAR TRANSPOSITION
# ============================================================

def menu_transposition():
    while True:
        clear()
        choice = select_sub(
            "📋 Columnar Transposition",
            [
                ("1", "Encrypt"),
                ("2", "Decrypt"),
                ("3", "Brute force (key ≤ 8)"),
                ("b", "← Back"),
            ],
            footer="↑↓ Navigate  ↵ Select  Esc/b Back",
        )

        if choice in ("", "b"):
            break

        text = Prompt.ask("[bold]Enter text[/bold]")
        try:
            if choice == "1":
                key = Prompt.ask("[bold]Key (alphabetic)[/bold]")
                if not key.isalpha():
                    console.print("[red]Key must be alphabetic.[/red]")
                    wait()
                    continue
                show_panel("Encrypted", encrypt_columnar(text, key), "cyan")
            elif choice == "2":
                key = Prompt.ask("[bold]Key (alphabetic)[/bold]")
                if not key.isalpha():
                    console.print("[red]Key must be alphabetic.[/red]")
                    wait()
                    continue
                show_panel("Decrypted", decrypt_columnar(text, key), "cyan")
            elif choice == "3":
                with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
                    p.add_task(description="Brute forcing...", total=None)
                    results = brute_columnar(text, max_key_len=8)
                if results:
                    rows = [[k, f"{sc:.1f}", p[:80]] for k, p, sc in results[:15]]
                    show_table("Transposition Brute Force",
                        [{"name": "Key", "style": "cyan"},
                         {"name": "Score", "style": "green", "justify": "right"},
                         {"name": "Plaintext", "style": "white"}],
                        rows)
                else:
                    console.print("[yellow]No likely results.[/yellow]")
                    wait()
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            wait()


# ============================================================
# A. LCG CRACKER
# ============================================================

def menu_lcg():
    clear()
    console.print(Panel(
        "Recover LCG parameters (modulus, multiplier, increment)\n"
        "from observed consecutive outputs.\n\n"
        "[dim]LCG: X_{n+1} = (a * X_n + c) mod m[/dim]\n\n"
        "Enter at least 6 consecutive state values.",
        title="🔢 LCG Cracker",
        border_style="blue",
    ))
    raw = Prompt.ask("[bold]Enter states (comma or space separated)[/bold]")
    states = [int(x.strip()) for x in raw.replace(',', ' ').split() if x.strip()]
    
    if len(states) < 6:
        console.print("[red]Need at least 6 consecutive states.[/red]")
        wait()
        return
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
        p.add_task(description="Cracking LCG...", total=None)
        result = crack_lcg(states)
    
    if result["status"] == "error":
        console.print(f"[red]{result['error']}[/red]")
        wait()
        return
    
    rows = [
        ["Modulus (m)", str(result["modulus"])],
        ["Multiplier (a)", str(result["multiplier"])],
        ["Increment (c)", str(result["increment"])],
        ["Next 5 values", ", ".join(str(v) for v in result["next_values"])],
    ]
    show_table("LCG Cracked",
        [{"name": "Parameter", "style": "cyan"}, {"name": "Value", "style": "green"}],
        rows)


# ============================================================
# B. MT19937 PREDICTOR
# ============================================================

def menu_mt19937():
    while True:
        clear()
        choice = select_sub(
            "🎰 MT19937 Predictor",
            [
                ("1", "Clone from 624 outputs"),
                ("2", "Brute-force seed from first output"),
                ("3", "Generate keystream from seed"),
                ("4", "Simulate MT19937 output"),
                ("b", "← Back"),
            ],
            footer="↑↓ Navigate  ↵ Select  Esc/b Back",
        )
        
        if choice in ("", "b"):
            break
        
        try:
            if choice == "1":
                raw = Prompt.ask("[bold]Enter 624 consecutive 32-bit outputs (comma/space separated)[/bold]")
                outputs = [int(x.strip()) for x in raw.replace(',', ' ').split() if x.strip()]
                if len(outputs) < 624:
                    console.print("[red]Need at least 624 outputs.[/red]")
                    wait()
                    continue
                with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
                    p.add_task(description="Cloning MT19937...", total=None)
                    cloned = clone_mt19937(outputs[:624])
                next_vals = [cloned.rand() for _ in range(5)]
                show_panel("MT19937 Cloned",
                    f"[green]Next 5 outputs:[/green]\n" + "\n".join(f"  {v}" for v in next_vals),
                    "magenta")
            
            elif choice == "2":
                first = int(Prompt.ask("[bold]First 32-bit output[/bold]"))
                max_seed = int(Prompt.ask("[bold]Max seed to try[/bold]", default="1000000"))
                console.print(f"[yellow]Brute-forcing seed up to {max_seed}...[/yellow]")
                seed = crack_mt19937_seed(first, max_seed)
                if seed is not None:
                    show_panel("MT19937 Seed Found",
                        f"[bold green]Seed:[/bold green] {seed}", "green")
                else:
                    console.print("[yellow]Seed not found in range.[/yellow]")
                    wait()
            
            elif choice == "3":
                seed = int(Prompt.ask("[bold]Seed[/bold]"))
                length = int(Prompt.ask("[bold]Keystream length (bytes)[/bold]", default="32"))
                ks = mt19937_keystream(seed, length)
                show_panel("MT19937 Keystream",
                    f"[green]Hex:[/green] {ks.hex()}\n[green]Raw:[/green] {ks.decode(errors='replace')}",
                    "magenta")
            
            elif choice == "4":
                seed = int(Prompt.ask("[bold]Seed[/bold]"))
                count = int(Prompt.ask("[bold]Number of outputs[/bold]", default="10"))
                mt = MT19937(seed)
                vals = [mt.rand() for _ in range(count)]
                show_panel("MT19937 Output",
                    "\n".join(f"  [{i}] {v}" for i, v in enumerate(vals)), "magenta")
        
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            wait()


# ============================================================
# C. LFSR / BERLEKAMP-MASSEY
# ============================================================

def menu_lfsr():
    clear()
    console.print(Panel(
        "Recover LFSR structure from observed output bits\n"
        "using the Berlekamp-Massey algorithm.\n\n"
        "Enter at least 64 bits (0s and 1s) — more bits = better results.",
        title="📟 LFSR / Berlekamp-Massey",
        border_style="blue",
    ))
    raw = Prompt.ask("[bold]Enter known bits (e.g. 01001101...)[/bold]")
    bits = [int(c) for c in raw.strip() if c in '01']
    
    if len(bits) < 32:
        console.print("[red]Need at least 32 bits (64+ recommended).[/red]")
        wait()
        return
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
        p.add_task(description="Running Berlekamp-Massey...", total=None)
        max_len = min(len(bits) // 2, 32)
        result = recover_lfsr(bits, max_len)
    
    if result["status"] == "error":
        console.print(f"[red]{result['error']}[/red]")
        wait()
        return
    
    tap_str = ", ".join(str(t) for t in result["taps"])
    rows = [
        ["LFSR Length", str(result["length"])],
        ["Non-zero coefficients", str(result["n_coeffs"])],
        ["Tap positions (0-indexed)", tap_str],
        ["Polynomial (binary)", "".join(str(c) for c in result["polynomial"])],
    ]
    show_table("LFSR Recovered",
        [{"name": "Property", "style": "cyan"}, {"name": "Value", "style": "green"}],
        rows)
    
    if Prompt.ask("[dim]Predict next bits?[/dim]", choices=["y", "n"], default="y") == "y":
        state_input = Prompt.ask("[bold]Enter current state (binary)[/bold]")
        state = int(state_input.strip(), 2) if state_input.strip() else 0
        count = int(Prompt.ask("[bold]How many bits?[/bold]", default="16"))
        
        predicted = predict_lfsr(state, result["taps"], result["length"], count)
        show_panel("Predicted Bits",
            f"[green]{' '.join(str(b) for b in predicted)}[/green]", "cyan")


# ============================================================
# D. BLOCK CIPHER ATTACKS
# ============================================================

def _make_ecb_oracle():
    """Create a test ECB oracle for demo purposes."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        key = os.urandom(16)
        secret_suffix = b"SECRET_DATA_HERE"
        
        def oracle(plaintext: bytes) -> bytes:
            data = plaintext + secret_suffix
            padded = pad_pkcs7(data)
            cipher = Cipher(algorithms.AES(key), modes.ECB())
            encryptor = cipher.encryptor()
            return encryptor.update(padded) + encryptor.finalize()
        
        return oracle, secret_suffix
    except ImportError:
        return None, None


def menu_block_ciphers():
    while True:
        clear()
        choice = select_sub(
            "🧱 Block Cipher Attacks",
            [
                ("1", "Detect block size & ECB mode"),
                ("2", "ECB byte-at-a-time oracle (demo)"),
                ("3", "CBC bit-flipping (info)"),
                ("4", "Padding oracle attack (manual)"),
                ("5", "CTR nonce reuse (crib drag)"),
                ("6", "PKCS#7 pad / unpad utility"),
                ("b", "← Back"),
            ],
            footer="↑↓ Navigate  ↵ Select  Esc/b Back",
        )
        
        if choice in ("", "b"):
            break
        
        try:
            if choice == "1":
                console.print("[yellow]Note: Requires an ECB oracle function.[/yellow]")
                block_size = int(Prompt.ask("[bold]Expected block size[/bold]", default="16"))
                is_ecb = Prompt.ask("[bold]Check if this looks like ECB? (known repeating blocks)[/bold]", choices=["y", "n"], default="n")
                show_panel("Block Cipher Detection",
                    f"[green]Detected block size:[/green] {block_size} (manual)\n"
                    f"[green]ECB mode:[/green] {'Yes (likely)' if is_ecb == 'y' else 'Unknown'}",
                    "blue")
            
            elif choice == "2":
                oracle, secret = _make_ecb_oracle()
                if oracle is None:
                    console.print("[red]Install 'cryptography' package for the demo.[/red]")
                    console.print("[dim]pip install cryptography[/dim]")
                    wait()
                    continue
                
                with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
                    p.add_task(description="Running ECB oracle attack...", total=None)
                    bs = detect_block_size(oracle)
                    ecb = detect_ecb(oracle, bs)
                    recovered = ecb_oracle_attack_v2(oracle)
                
                rows = [
                    ["Block size", str(bs)],
                    ["Is ECB", "Yes" if ecb else "No"],
                    ["Recovered secret", recovered.decode(errors='replace')],
                    ["Actual secret", secret.decode(errors='replace')],
                    ["Match", "✓" if recovered == secret else "✗"],
                ]
                show_table("ECB Oracle Attack Demo",
                    [{"name": "Property", "style": "cyan"}, {"name": "Value", "style": "green"}],
                    rows)
            
            elif choice == "3":
                console.print(Panel(
                    "[bold]CBC Bit-Flipping Attack[/bold]\n\n"
                    "Given a CBC ciphertext block C_i and its decrypted (intermediate) "
                    "plaintext P_i, you can modify the previous block C_{{i-1}} to "
                    "control what P_i decrypts to:\n\n"
                    "[cyan]P'_i = Dec(C_i) XOR C'_{{i-1}}[/cyan]\n"
                    "[cyan]C'_{{i-1}} = C_{{i-1}} XOR P_i XOR P'_i[/cyan]\n\n"
                    "Use the [bold]cbc_bit_flip()[/bold] function in your own scripts:\n"
                    "[dim]from crypto_tool.block_ciphers import cbc_bit_flip[/dim]",
                    title="CBC Bit-Flipping",
                    border_style="yellow",
                ))
                wait()
            
            elif choice == "4":
                console.print(Panel(
                    "[bold]Padding Oracle Attack[/bold]\n\n"
                    "Decrypt any CBC ciphertext using a padding oracle.\n\n"
                    "In your own script:\n"
                    "[dim]from crypto_tool.block_ciphers import padding_oracle_attack[/dim]\n\n"
                    "You provide an oracle function:\n"
                    "[dim]def oracle(iv: bytes, ct_block: bytes) -> bool:[/dim]\n"
                    "Returns True if padding is valid, False otherwise.\n\n"
                    "Then:\n"
                    "[dim]pt = padding_oracle_attack(oracle, iv, ciphertext)[/dim]",
                    title="Padding Oracle Attack",
                    border_style="yellow",
                ))
                wait()
            
            elif choice == "5":
                ct1_hex = Prompt.ask("[bold]Ciphertext 1 (hex)[/bold]")
                ct2_hex = Prompt.ask("[bold]Ciphertext 2 (hex)[/bold]")
                ct1 = bytes.fromhex(ct1_hex.strip())
                ct2 = bytes.fromhex(ct2_hex.strip())
                
                known = Prompt.ask("[bold]Known word for crib dragging[/bold]", default="the ")
                results = crib_drag(ct1, ct2, known)
                
                if results:
                    rows = [[str(pos), p1[:40], p2[:40]] for pos, p1, p2 in results[:20]]
                    show_table("Crib Drag Results",
                        [{"name": "Pos", "style": "cyan", "justify": "right"},
                         {"name": "P1 guess", "style": "green"},
                         {"name": "P2 guess", "style": "green"}],
                        rows)
                else:
                    # Try statistical recovery
                    console.print("[yellow]No crib drag matches. Trying statistical recovery...[/yellow]")
                    pts = ctr_nonce_reuse_full([ct1, ct2])
                    for i, pt in enumerate(pts):
                        console.print(f"[bold]Plaintext {i+1}:[/bold] {pt.decode(errors='replace')}")
                    wait()
            
            elif choice == "6":
                action = Prompt.ask("[bold]Pad or Unpad?[/bold]", choices=["pad", "unpad"], default="pad")
                data = Prompt.ask("[bold]Enter data[/bold]").encode()
                block_size = int(Prompt.ask("[bold]Block size[/bold]", default="16"))
                
                if action == "pad":
                    result = pad_pkcs7(data, block_size)
                    show_panel(f"PKCS#7 Padded ({block_size})",
                        f"[green]Hex:[/green] {result.hex()}\n[green]Raw:[/green] {result.decode(errors='replace')}",
                        "blue")
                else:
                    try:
                        result = unpad_pkcs7(data)
                        show_panel(f"PKCS#7 Unpadded ({block_size})",
                            f"[green]Hex:[/green] {result.hex()}\n[green]Raw:[/green] {result.decode(errors='replace')}",
                            "blue")
                    except ValueError as e:
                        console.print(f"[red]Invalid padding: {e}[/red]")
                        wait()
        
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            wait()


# ============================================================
# E. DSA/ECDSA NONCE REUSE ATTACK
# ============================================================

def menu_dsa_attack():
    clear()
    console.print(Panel(
        "[bold]DSA/ECDSA Nonce Reuse Attack[/bold]\n\n"
        "When two signatures share the same nonce k (same r value),\n"
        "the private key can be recovered directly:\n\n"
        "  [cyan]s1 = k⁻¹(z1 + r·d) mod n[/cyan]\n"
        "  [cyan]s2 = k⁻¹(z2 + r·d) mod n[/cyan]\n\n"
        "  Subtract: [bold]k = (z1−z2)·(s1−s2)⁻¹ mod n[/bold]\n"
        "  Then:     [bold]d = (s1·k − z1)·r⁻¹ mod n[/bold]\n\n"
        "Enter two signatures (r, s1, s2) with the message hashes (z1, z2)\n"
        "and the subgroup order n.",
        title="📝 DSA/ECDSA Attack",
        border_style="yellow",
    ))

    try:
        r_input = Prompt.ask("[bold]r (same in both signatures)[/bold]")
        r = int(r_input, 16) if r_input.startswith("0x") else int(r_input)

        s1_input = Prompt.ask("[bold]s1 (first signature)[/bold]")
        s1 = int(s1_input, 16) if s1_input.startswith("0x") else int(s1_input)

        s2_input = Prompt.ask("[bold]s2 (second signature)[/bold]")
        s2 = int(s2_input, 16) if s2_input.startswith("0x") else int(s2_input)

        z1_input = Prompt.ask("[bold]z1 (hash of first message, as int)[/bold]")
        z1 = int(z1_input, 16) if z1_input.startswith("0x") else int(z1_input)

        z2_input = Prompt.ask("[bold]z2 (hash of second message, as int)[/bold]")
        z2 = int(z2_input, 16) if z2_input.startswith("0x") else int(z2_input)

        n_input = Prompt.ask("[bold]n (subgroup order)[/bold]")
        n = int(n_input, 16) if n_input.startswith("0x") else int(n_input)

        d, k = recover_private_key_from_nonce_reuse(r, s1, s2, z1, z2, n)

        show_panel("🔓 Key Recovered!",
            f"[bold green]Private key d:[/bold green] {d}\n"
            f"[green]  Hex:[/green] {hex(d)}\n\n"
            f"[bold yellow]Nonce k:[/bold yellow] {k}\n"
            f"[yellow]  Hex:[/yellow] {hex(k)}\n\n"
            f"[dim]Verify: (s1·k − z1) · r⁻¹ ≡ (s2·k − z2) · r⁻¹  (mod n)[/dim]",
            "green")

    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        wait()


# ============================================================
# F. GCM FORBIDDEN ATTACK
# ============================================================

def menu_gcm_forbidden():
    clear()
    console.print(Panel(
        "[bold]AES-GCM Nonce Reuse (Forbidden Attack)[/bold]\n\n"
        "If the same nonce is used twice with the same AES-GCM key:\n"
        "  • The keystream is identical → C₁ XOR C₂ = P₁ XOR P₂\n"
        "  • The GHASH authentication key H can be recovered\n"
        "  • Once H is known, tags can be forged for any ciphertext\n\n"
        "Enter at least 2 messages encrypted with the same nonce+key.\n"
        "Each message: AAD (hex), Ciphertext (hex), Tag (hex).",
        title="🔐 GCM Forbidden Attack",
        border_style="magenta",
    ))

    try:
        n_messages = IntPrompt.ask("[bold]Number of messages[/bold]", default=2)
        if n_messages < 2:
            console.print("[red]Need at least 2 messages.[/red]")
            wait()
            return

        messages = []
        for i in range(n_messages):
            console.print(f"\n[bold cyan]Message {i+1}:[/bold cyan]")
            aad = Prompt.ask("  AAD (hex, empty if none)", default="")
            ct = Prompt.ask("  Ciphertext (hex)")
            tag = Prompt.ask("  Tag (hex)")

            aad_bytes = bytes.fromhex(aad) if aad else b''
            ct_bytes = bytes.fromhex(ct)
            tag_bytes = bytes.fromhex(tag)
            messages.append((aad_bytes, ct_bytes, tag_bytes))

        # Step 1: Recover GHASH key H and keystream
        console.print("\n[yellow]Recovering GHASH key H and keystream...[/yellow]")
        ciphertexts = [m[1] for m in messages]
        ks, h, ek_j0 = recover_keystream(messages)
        if h is not None:
            console.print(f"[green]GHASH key H recovered:[/green] {hex(h)}")
            console.print(f"[green]E(K, J0) recovered:[/green] {ek_j0.hex()}")
        else:
            console.print("[yellow]Could not uniquely determine H (need 3+ messages).[/yellow]")

        if ks is None or len(ks) == 0:
            console.print("[red]Keystream recovery failed.[/red]")
            wait()
            return

        # Step 2: Decrypt
        plaintexts = decrypt_with_keystream(ciphertexts, ks)

        console.print()
        for i, pt in enumerate(plaintexts):
            console.print(f"[bold]Plaintext {i+1}:[/bold] {pt.decode(errors='replace')}")

        # Option to forge a tag
        if h is not None and ek_j0 and Prompt.ask("\n[dim]Forge a tag for custom data?[/dim]",
                                                   choices=["y", "n"], default="n") == "y":
            forge_aad = Prompt.ask("  AAD (hex, empty if none)", default="")
            forge_ct = Prompt.ask("  Ciphertext (hex)")
            forge_aad_bytes = bytes.fromhex(forge_aad) if forge_aad else b''
            forge_ct_bytes = bytes.fromhex(forge_ct)
            forged = forge_tag(h, forge_aad_bytes, forge_ct_bytes, ek_j0)
            console.print(f"[bold green]Forged tag:[/bold green] {forged.hex()}")

        wait()

    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        wait()


# ============================================================
# G. HASH LENGTH EXTENSION
# ============================================================

def menu_hash_ext():
    while True:
        clear()
        choice = select_sub(
            "🔗 Hash Length Extension",
            [
                ("1", "MD5 length extension"),
                ("2", "SHA1 length extension"),
                ("3", "SHA256 length extension"),
                ("b", "← Back"),
            ],
            footer="↑↓ Navigate  ↵ Select  Esc/b Back",
        )

        if choice in ("", "b"):
            break

        if choice == "1":
            algo = "md5"
        elif choice == "2":
            algo = "sha1"
        else:
            algo = "sha256"

        console.print(Panel(
            "[bold]Hash Length Extension Attack[/bold]\n\n"
            "Given a known hash H(secret || message) and the length of\n"
            "(secret || message), compute H(secret || message || suffix)\n"
            "without knowing the secret.",
            title=f"🔗 {algo.upper()}",
            border_style="blue",
        ))

        try:
            h = Prompt.ask(f"[bold]{algo.upper()} hash (hex)[/bold]")
            append_data = Prompt.ask("[bold]Data to append[/bold]")
            orig_len = IntPrompt.ask("[bold]Length of (secret || message) in bytes[/bold]")

            if algo == "md5":
                result = md5_extend(h, append_data, orig_len)
            elif algo == "sha1":
                result = sha1_extend(h, append_data, orig_len)
            else:
                result = sha256_extend(h, append_data, orig_len)

            glue_len = len(md5_pad(orig_len)) if algo == "md5" else (
                len(sha1_pad(orig_len)) if algo == "sha1" else len(sha256_pad(orig_len))
            )
            total = orig_len + glue_len + len(append_data)

            verify_opts = ["y", "n"]
            do_verify = Prompt.ask(
                "[dim]Do you have the original full message to verify?[/dim]",
                choices=verify_opts, default="n"
            )
            verify_info = ""
            if do_verify == "y":
                orig_data = Prompt.ask("[bold]Enter the original full message[/bold]")
                if algo == "md5":
                    from .hash_ext import md5
                    expected = md5(orig_data.encode() if isinstance(orig_data, str) else orig_data)
                elif algo == "sha1":
                    from .hash_ext import sha1
                    expected = sha1(orig_data.encode() if isinstance(orig_data, str) else orig_data)
                else:
                    from .hash_ext import sha256
                    expected = sha256(orig_data.encode() if isinstance(orig_data, str) else orig_data)
                ok = expected == h.lower()
                verify_info = f"\n[green]Verify:[/green] hash of {orig_data!r} = {expected} — {'✓ match' if ok else '[red]✗ MISMATCH[/red]'}"

            show_panel(
                f"{algo.upper()} Length Extension Result",
                f"[green]Original hash:[/green]   {h}\n"
                f"[green]Appended data:[/green]   {append_data}\n"
                f"[green]Original length:[/green] {orig_len} bytes\n"
                f"[green]Glue padding:[/green]    {glue_len} bytes\n"
                f"[green]Total new len:[/green]   {total} bytes\n\n"
                f"[bold cyan]Extended hash:[/bold cyan] {result}"
                f"{verify_info}",
                "cyan",
            )
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            wait()


# ============================================================
# H. DIFFIE-HELLMAN ATTACKS
# ============================================================

def menu_dh():
    while True:
        clear()
        choice = select_sub(
            "🔐 Diffie-Hellman Attacks",
            [
                ("1", "Baby-step Giant-step (BSGS)"),
                ("2", "Pohlig-Hellman DLP solver"),
                ("3", "Small subgroup attack"),
                ("4", "Check DH parameters for weaknesses"),
                ("b", "← Back"),
            ],
            footer="↑↓ Navigate  ↵ Select  Esc/b Back",
        )

        if choice in ("", "b"):
            break

        try:
            if choice == "1":
                console.print(Panel(
                    "[bold]Baby-step Giant-step[/bold]\n\n"
                    "Solve g^x ≡ h (mod p) for x < n.\n"
                    "Best for small search spaces (x < 2³²).",
                    title="BSGS",
                    border_style="blue",
                ))
                g = int(Prompt.ask("[bold]Generator g[/bold]"))
                h = int(Prompt.ask("[bold]Result h[/bold]"))
                p = int(Prompt.ask("[bold]Modulus p[/bold]"))
                n_input = Prompt.ask("[bold]Upper bound n (optional)[/bold]", default="")
                n = int(n_input) if n_input else None
                x = bsgs(g, h, p, n)
                if x is not None:
                    show_panel("BSGS Result",
                        f"[green]Discrete log x =[/green] {x}\n"
                        f"[dim]Check: {g}^{x} mod {p} = {pow(g, x, p)}[/dim]",
                        "green")
                else:
                    show_panel("BSGS Result", "[yellow]Not found (increase n or check inputs).[/yellow]", "yellow")

            elif choice == "2":
                console.print(Panel(
                    "[bold]Pohlig-Hellman DLP Solver[/bold]\n\n"
                    "Automatically factor p-1 and solve DLP\n"
                    "using CRT combination of small subgroup solutions.",
                    title="Pohlig-Hellman",
                    border_style="blue",
                ))
                g = int(Prompt.ask("[bold]Generator g[/bold]"))
                h = int(Prompt.ask("[bold]Result h[/bold]"))
                p = int(Prompt.ask("[bold]Modulus p[/bold]"))
                x = pohlig_hellman(g, h, p)
                if x is not None:
                    show_panel("Pohlig-Hellman Result",
                        f"[green]Discrete log x =[/green] {x}\n"
                        f"[dim]Check: {g}^{x} mod {p} = {pow(g, x, p)}[/dim]",
                        "green")
                else:
                    show_panel("Pohlig-Hellman Result",
                        "[yellow]Failed (p-1 has no small factors).[/yellow]", "yellow")

            elif choice == "3":
                console.print(Panel(
                    "[bold]Small Subgroup Attack[/bold]\n\n"
                    "Given a public key, a generator, and a known small factor\n"
                    "of p-1, recover the secret modulo that factor.\n\n"
                    "The generator may have order (p-1) or a smaller subgroup.",
                    title="Small Subgroup Attack",
                    border_style="blue",
                ))
                pub = int(Prompt.ask("[bold]Received public key (int)[/bold]"))
                g = int(Prompt.ask("[bold]Generator (base point)[/bold]"))
                p = int(Prompt.ask("[bold]Modulus p[/bold]"))
                factor = IntPrompt.ask("[bold]Small divisor of p-1[/bold]")
                x = small_subgroup_attack(pub, g, p, factor)
                if x is not None:
                    show_panel("Small Subgroup Attack Result",
                        f"[green]Secret mod {factor} = {x}[/green]", "green")
                else:
                    show_panel("Small Subgroup Attack",
                        "[yellow]Attack failed (factor may not divide p-1, or secret mod factor = 0).[/yellow]", "yellow")

            elif choice == "4":
                console.print(Panel(
                    "[bold]DH Parameter Check[/bold]\n\n"
                    "Analyze Diffie-Hellman parameters for weaknesses,\n"
                    "including small subgroup attacks and safe prime status.",
                    title="DH Parameter Check",
                    border_style="blue",
                ))
                p_input = Prompt.ask("[bold]Modulus p[/bold]")
                p = int(p_input)
                g_input = Prompt.ask("[bold]Generator g (optional)[/bold]", default="")
                g = int(g_input) if g_input else None

                with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as pbar:
                    pbar.add_task(description="Analyzing parameters...", total=None)
                    result = check_dh_parameters(p, g)

                rows = [
                    ["p", str(result["p"])],
                    ["Bits", str(result["bits"])],
                    ["Is prime (likely)", str(result["is_prime"])],
                    ["Is safe prime", str(result["is_safe_prime"])],
                ]
                if result["g"] is not None:
                    rows.append(["Generator g", str(result["g"])])

                if result["small_factors_of_p_minus_1"]:
                    sf = ", ".join(str(f) for f in sorted(set(result["small_factors_of_p_minus_1"])))
                    rows.append(["Small factors of p-1", sf])

                show_table("DH Parameter Analysis",
                    [{"name": "Property", "style": "cyan"}, {"name": "Value", "style": "green"}],
                    rows)

                if result["subgroup_attacks"]:
                    srows = []
                    for attack in result["subgroup_attacks"]:
                        srows.append([
                            str(attack["factor"]),
                            str(attack["max_secret_bits"]),
                            "✓" if attack["feasible"] else "✗",
                        ])
                    show_table("Subgroup Attack Feasibility",
                        [{"name": "Factor", "style": "cyan", "justify": "right"},
                         {"name": "Max secret bits", "style": "yellow", "justify": "right"},
                         {"name": "Feasible", "style": "green"}],
                        srows)

                if result["warnings"]:
                    for w in result["warnings"]:
                        console.print(f"[yellow]• {w}[/yellow]")
                    wait()

        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            wait()


# ============================================================
# ENTRY
# ============================================================

_original_english_freq_cache = {}


def run():
    try:
        main_menu_loop()
    except KeyboardInterrupt:
        clear()
        console.print("\n[bold yellow]Interrupted. Goodbye![/bold yellow]")
        sys.exit(0)


if __name__ == "__main__":
    run()
