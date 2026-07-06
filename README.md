<p align="center">
  <img src="preview.svg" alt="CTF Crypto Toolkit Preview" width="100%">
</p>

<h1 align="center">🔐 CipherSmith</h1>
<p align="center">
  <strong>Keyboard-driven TUI for solving cryptography challenges.</strong><br>
  Encoding · Classical · XOR · RSA · Auto-Analyzer · Substitution · Transposition · PRNG · Block Ciphers
</p>

---

## Installation

```bash
# 1. Install the only dependency
pip install rich

# 2. Clone
git clone https://github.com/yourusername/ciphersmith.git
cd ciphersmith

# 3a. Run directly (no install)
python3 run.py

# 3b. Or install as a package (optional)
pip install .
# Then run from anywhere:
ciphersmith
```

> **Optional:** Block cipher demos (ECB oracle test) need `cryptography`:
> `pip install cryptography`

No other dependencies — all crypto logic is pure Python stdlib.

## Quick Start

## Features

| Category | What it does |
|---|---|
| **Encoding** | Base64, Base32, Hex, Binary — encode/decode/auto-detect |
| **Classical** | Caesar (enc/dec/brute force with scoring), ROT13, Vigenère |
| **XOR** | Single-byte (encrypt or brute all 256 keys), Repeating-key (encrypt or auto-crack via Hamming distance) |
| **Auto Analyzer** | Detects encoding → decodes → tries Caesar → tries XOR → scores by English fitness. Recursive multi-layer support. |
| **Hash ID** | Identifies MD5, SHA1, SHA224, SHA256, SHA384, SHA512 by length |
| **RSA** | Encrypt/decrypt, Wiener attack, small-e attack, common factor attack, Pollard's Rho factorization, modular inverse |
| **Frequency** | Letter distribution with visual bars, English fitness score, chi-squared |
| **Substitution** | Frequency analysis + hill climbing solver |
| **Transposition** | Columnar encrypt/decrypt, brute force up to key length 8 |
| **LCG Cracker** | Recover modulus, multiplier, increment from 6+ consecutive outputs |
| **MT19937** | Clone from 624 outputs, brute-force seed, generate keystream |
| **LFSR / BM** | Berlekamp-Massey algorithm to recover LFSR from output bits |
| **ECB Oracle** | Detect block size, detect ECB mode, byte-at-a-time plaintext extraction |
| **CBC Bit-Flip** | Modify ciphertext to control decrypted plaintext |
| **Padding Oracle** | Decrypt arbitrary ciphertext using a padding oracle |
| **CTR Nonce Reuse** | Crib dragging and statistical recovery with reused nonces |
| **PKCS#7** | Pad/unpad utility functions |

## Controls

```
↑↓   navigate
↵    select
Esc  go back
q    quit (main menu)
```

## Project Structure

```
├── run.py                 # Entry point
├── preview.svg            # Screenshot
└── crypto_tool/
    ├── tui.py              # Terminal UI (Rich)
    ├── select_menu.py      # Arrow-key menu widget
    ├── encoding.py         # Base64/32/hex/binary
    ├── classical.py        # Caesar, ROT13, Vigenère
    ├── xor.py              # Single-byte, repeating-key
    ├── analyzer.py         # Auto-detect + scoring
    ├── number_theory.py    # RSA, factorization
    ├── substitution.py     # Substitution solver
    ├── transposition.py    # Columnar transposition
    ├── prng.py             # LCG, MT19937, LFSR crackers
    ├── block_ciphers.py    # ECB, CBC, padding oracle, CTR attacks
    └── utils.py            # Frequency scoring, utilities
```

## Roadmap

- [ ] **Hex input toggle** — all prompts ask "Is this hex?" for raw byte input
- [ ] **Clipboard support** — paste/copy via `pyperclip`
- [ ] **File I/O** — read challenge files, save results
- [ ] **Hastad's broadcast attack**
- [ ] **Fermat factorization**
- [ ] **Boneh-Durfee attack**
- [ ] **Index of Coincidence** — auto-detect cipher type
- [ ] **RC4** — encrypt/decrypt, key reuse detection
- [ ] **Session history** — log + export
- [ ] **Themes** — light/dark mode
- [ ] **Export results as Markdown** — for CTF writeups

## Contributing

Pull requests are welcome! Help make this tool more advanced:

- Add new attack modules in `crypto_tool/`
- Improve scoring heuristics and detection
- Fix bugs or add test vectors
- UI polish or new features from the [Roadmap](#roadmap)

Just open a PR — all contributions appreciated.

## License

MIT
