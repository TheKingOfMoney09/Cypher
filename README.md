# Cypher

**A key-scrambled Gödel cipher: every password decodes the file, and a different password gives a different message.**

Cypher takes a message, tokenizes it with OpenAI's `cl100k_base` tokenizer, scrambles the token order with a password-derived permutation, and stores the result as a classical Gödel number:

```
N = 2^(b₀+1) · 3^(b₁+1) · 5^(b₂+1) · … · pₙ₋₁^(bₙ₋₁+1)
```

where `b₀ … bₙ₋₁` are the bytes of the permuted token stream (each token ID written as an LEB128 varint).

The key never blocks decoding. The **correct password** restores the original message; **any other password** decodes the same tokens in a different order, producing a different message. That was the point of the original "Gödel cipher" and it is preserved here.

> **Heads-up:** an earlier rewrite of this repo replaced this with Argon2id + XChaCha20-Poly1305 AEAD, which rejected wrong passwords with an error. That broke the intended behavior and has been removed. The trade-off is explained under [Security notes](#security-notes).

---

## What changed from the original snippet

| # | Original issue | Status in this repo |
|---|---|---|
| 1 | Did not compile with current `tiktoken-rs` (`decode` expects `&[u32]`, not `Vec<u32>`). | Fixed; builds against `tiktoken-rs` 0.12. |
| 2 | Messages over 256 tokens encoded fine but could never be decoded (encode used `tokens.len().max(256)` primes, decode hard-coded 256). | Fixed: there is no 256-prime pool; any message up to the symbol limit round-trips. |
| 3 | Wrong key produced a different token order and exit code 0. | **Kept as intended.** Any key always decodes: the right key gives the original text, any other key gives a different arrangement of the same tokens. No wrong-key error exists. |
| 4 | Key only shuffled primes; exponents were plaintext token IDs. | Replaced with a cleaner key-derived **token permutation** (compact varint bytes inside the Gödel number). Note: this is still a transposition, not strong encryption — see [Security notes](#security-notes). |
| 5 | Huge files and slow decoding (token IDs up to ~100,000 as prime exponents). | Exponents are byte values + 1 (1–256) and the decoder removes factors in `p^16` chunks. A 10-token sentence is ~1.5 KB and decodes in ~0.1 s (was ~140 KB / 0.44 s); 40 tokens is ~7.8 KB / ~0.11 s (was ~550 KB / 6.4 s). |
| 6 | Whitespace trimmed from messages/keys; key echoed; decode could panic on bad tokens; single-line only. | Whitespace preserved verbatim; password input hidden on a terminal; piped multi-line input and `--message-file` supported; detokenization is lossy-UTF-8 so any permutation decodes to valid text instead of erroring. |

---

## How it works

```
text
  │  cl100k_base tokenizer (tiktoken-rs)
  ▼
token IDs
  │  Argon2id(password, random 16-byte salt) → 32-byte seed
  │  ChaCha20 RNG → Fisher–Yates shuffle → key-dependent permutation π
  ▼
permuted token IDs  (c[i] = t[π[i]])
  │  unsigned LEB128 varints
  ▼
bytes b₀ … bₙ₋₁
  │  classical Gödel numbering: N = ∏ pᵢ^(bᵢ+1)
  ▼
header ‖ big-endian N                (the .godel file)
```

Decoding reverses the pipeline:

1. Read magic, salt, and the big-endian Gödel number `N`.
2. Divide `N` by successive primes to recover the varint bytes (rejecting non-canonical numbers, exponents above 256, and anything over the symbol limit).
3. Parse the varints into permuted token IDs.
4. Derive the same permutation `π` from the password and salt and invert it.
5. Detokenize with `cl100k_base` (lossy UTF-8 so even a scrambled byte order becomes text).

With the **correct** password, step 4 restores the original order exactly. With a **different** password, a different `π` is generated, so the same tokens land in different positions and detokenize to a different message. The command succeeds either way.

### How many different messages?

For a message of `n` distinct tokens there are `n!` possible token orders. A 10-token sentence has 3,628,800 arrangements; 14 distinct tokens gives 87,178,291,200 (~87 billion) arrangements. The password and random salt select which permutation the ciphertext stores; any password selects a different inverse, so the same file can decode to a different arrangement under each key.

Two limits are mathematical, not bugs:

- Messages with **0 or 1 token** (empty text or a single token) have only one arrangement, so every password gives the same text.
- Messages whose tokens are **all identical** (for example `"the the the"`) also have only one distinct arrangement.

The empty message is valid: its ciphertext bytes are empty, so `N = 1`.

---

## File format (v2)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic `GODELC02` (includes format version) |
| 8 | 16 | Random Argon2id salt |
| 24 | variable | Gödel number `N`, big-endian, no leading zero bytes |

Fixed parameters: Argon2id with the crate defaults (19 MiB memory, 2 iterations, 1 lane, 32-byte output) as the ChaCha20 seed; ChaCha20 RNG with Fisher–Yates and rejection sampling; `cl100k_base` tokenizer.

The salt is random for every encryption, is stored in the file, and is required to derive the permutation. Encrypting the same message with the same password twice therefore gives different files (and a different permutation of the tokens each time).

---

## Install & build

Requires Rust with edition 2024 support (tested with Rust 1.100.1).

```powershell
cargo build --release
# binary: target\release\cypher.exe on Windows, target/release/cypher elsewhere
```

Or install it into Cargo's bin directory:

```powershell
cargo install --path .
```

---

## Usage

```
cypher encode <output_file> [--message-file <path>]
cypher decode <input_file>
cypher --help
```

### Interactive terminal

```powershell
PS> .\target\release\cypher.exe encode message.godel
Enter secret key:            # hidden, not echoed
Enter message: The quick brown fox jumps over the lazy dog.
Encoded 10 tokens in 107.2ms
Saved 1479 bytes to message.godel

PS> .\target\release\cypher.exe decode message.godel
Enter secret key:
Decoded 10 tokens in 103.1ms
Message: The quick brown fox jumps over the lazy dog.

PS> .\target\release\cypher.exe decode message.godel
Enter secret key:            # a different password
Decoded 10 tokens in 100.4ms
Message:  quickThe jumps. the brown fox over lazy dog
# exit code 0 — decoding was not blocked
```

### Piped / scripted

When stdin is not a terminal there are no prompts:

- `encode`: the **first line** is the secret key; **everything after it** (verbatim, including newlines and spaces) is the message.
- `decode`: the first line is the secret key.

```powershell
"my-secret-key`nThe quick brown fox jumps over the lazy dog." | .\target\release\cypher.exe encode message.godel
"my-secret-key" | .\target\release\cypher.exe decode message.godel
"some-other-key" | .\target\release\cypher.exe decode message.godel   # different message, exit 0
```

On Unix shells the same form works with `printf`:

```sh
printf 'my-secret-key\nThe quick brown fox jumps over the lazy dog.\n' | cypher encode message.godel
printf 'my-secret-key\n' | cypher decode message.godel
```

The decoded message is printed after `Message: `. A different password prints a different message and still exits 0; only malformed files (truncated header, bad magic, non-canonical Gödel number, invalid varints, over-limit message) produce an error and a non-zero exit code.

### Message from a file

Useful for long or multi-line messages. The key is still read from the terminal (or the first line of piped stdin):

```powershell
.\target\release\cypher.exe encode letter.godel --message-file letter.txt
```

### Quick GUI (Python)

`scripts/cypher_gui.py` is a small Tkinter front-end for the compiled binary. It needs no third-party packages — only Python 3 with the standard `tkinter` module and a built `cypher` executable.

```powershell
# from the project folder
python scripts\cypher_gui.py
# or, on Windows, without a console window:
pythonw scripts\cypher_gui.py
```

- **Encode tab:** enter the secret key and a message, choose where to save the `.godel` file, then click **Encode and Save** (or press `Ctrl+Enter`).
- **Decode tab:** enter any secret key, pick a `.godel` file, then click **Decode**. The right key shows the original message; a different key shows a different arrangement and still succeeds. **Copy result** copies the decoded text.
- The GUI uses the first `cypher.exe` it finds under `target\release`, `target\debug`, or on `PATH`. Set the `CYPHER_BIN` environment variable to point at a specific executable.

If the binary has not been built yet, the GUI reports that and tells you to run `cargo build --release`.

---

## Limits and performance

The Gödel number is inherently an exponential-size framing (~180 bytes on disk per symbol), so Cypher is intentionally limited to small messages.

- **Limit:** 1024 symbols (bytes of the serialized token stream). Messages beyond the limit are rejected *before* anything is written.
- In practice this is roughly 400–600 English tokens, depending on each token's varint size.

Measured on Windows 11, Rust 1.100.1, `--release`:

| Message | Tokens | File size | Encode | Decode |
|---|---:|---:|---:|---:|
| The quick brown fox jumps over the lazy dog. | 10 | ~1,400–1,500 B | ~110 ms | ~105 ms |
| 40-token paragraph about Gödel numbering | 40 | 7,811 B | ~112 ms | ~113 ms |
| Cypher explanation repeated 4× | 112 | 27,822 B | ~107 ms | ~223 ms |
| "the the …" × 300 (regression test for the 256-token bug) | 300 | 60,491 B | ~150 ms | ~634 ms |
| 1024 random symbols (worst case, benchmark) | — | ~185 KB | ~0.3 s | ~3.4 s |

Short-message time is dominated by Argon2id (~19 MiB, 2 iterations); decoding grows roughly quadratically with the number of symbols because of big-integer division. File sizes vary by a few hundred bytes from run to run because the permuted token order (and therefore the varint bytes and Gödel exponents) is randomized by the salt.

---

## Security notes

This project does what the original idea asked for, and it is important to be precise about what that means:

- **The password does not gate decoding.** Any structurally valid file decodes under any password; there is no authentication tag and no integrity check. That is deliberate and required for "a different key gives a different message".
- **What the password hides is token order.** The permutation is derived from `Argon2id(password, salt)` and a random salt, and only the right password restores the real order. A wrong password produces a different permutation, which detokenizes to a different arrangement of the same tokens.
- **The token multiset is not secret.** Anyone can factor the Gödel number (or read the byte stream) and recover the permuted token IDs, hence which tokens appear in the message and in what scrambled order, without any password. This is a transposition/permutation obfuscation, not modern encryption. Strong confidentiality and "every wrong key yields a valid different message" cannot both hold for the same ciphertext unless you use something like honey encryption over a plausible-message distribution.
- **No tamper detection.** Modifying the salt simply changes the permutation; modifying the number either produces a different token stream or fails structural validation (non-canonical number, invalid varint). Neither is reported as tampering.
- **Argon2id (19 MiB, t=2) slows password guessing**, but it does not fix the fundamental transposition weakness above.
- **Random salt** means encrypting the same message twice never produces the same file or the same permutation.
- **Not for secrets.** This is an educational/experimental implementation of the original Gödel-number cipher idea and has not been independently audited. Do not use it to protect sensitive data.

---

## Testing

```powershell
cargo test
```

44 tests: 29 unit tests (library) + 15 end-to-end CLI tests.

- **Gödel numbering** (`src/godel.rs`): known small values, prime generation, round-trips including boundary bytes `0`/`255`, rejection of zero, gaps in prime factors, exponents over 256, and the symbol limit.
- **Token serialization** (`src/tokens.rs`): LEB128 known encodings, all common cl100k ID ranges, empty stream, truncated varints, `u32` overflow, invalid IDs.
- **Cipher** (`src/cipher.rs`): round-trips (short, empty, whitespace, multi-line, Unicode/Romanian, `<|endoftext|>`, **300 tokens**), wrong password decodes to a different message, same wrong key is deterministic, different wrong keys give different messages, wrong password on Unicode still decodes, fresh salt/ciphertext per call, salt-independent round-trips, structural errors (truncation, bad magic, zero number, prime gap, odd/non-canonical number), oversized-message rejection, header layout.
- **CLI** (`tests/cli.rs`): real binary with piped stdin — round-trips, whitespace/multi-line verbatim preservation, whitespace-containing passwords, empty message, Unicode, 300-token regression, wrong password gives a different message with exit 0, wrong password on Unicode, corrupt/truncated/odd-number file rejection, message-too-long without writing output, `--message-file`, empty key, usage/help, ciphertext randomization.

Helper scripts:

```powershell
# run formatting check, clippy, tests and a release build
powershell -ExecutionPolicy Bypass -File scripts/run-tests.ps1

# small end-to-end demo (creates files in a temp directory)
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
```

GitHub Actions runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --locked` on every push and pull request (`.github/workflows/ci.yml`).

---

## Project layout

```
Cypher/
├── Cargo.toml, Cargo.lock
├── README.md
├── .gitignore
├── .github/workflows/ci.yml
├── scripts/
│   ├── cypher_gui.py     # quick Tkinter GUI front-end
│   ├── demo.ps1          # end-to-end walkthrough
│   └── run-tests.ps1     # fmt + clippy + test + release build
├── src/
│   ├── main.rs           # CLI (interactive + piped + --message-file)
│   ├── lib.rs            # public exports
│   ├── cipher.rs         # Argon2id + ChaCha20 permutation + file format
│   ├── godel.rs          # Gödel encoding/decoding and primes
│   └── tokens.rs         # cl100k token IDs <-> LEB128 varints
└── tests/
    └── cli.rs            # end-to-end binary tests
```

### Library use

```rust
use cypher::{decrypt_file, encrypt_text};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let original = "The quick brown fox jumps over the lazy dog.";
    let enc = encrypt_text("my-secret-key", original)?;
    std::fs::write("message.godel", &enc.data)?;

    let right = decrypt_file("my-secret-key", &enc.data)?;
    assert_eq!(right.text, original);

    let wrong = decrypt_file("wrong-key", &enc.data)?; // still succeeds
    assert_ne!(wrong.text, original);                 // different arrangement

    Ok(())
}
```
