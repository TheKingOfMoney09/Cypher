# Cypher

**Authenticated encryption framed as a Gödel number.**

Cypher takes a message, tokenizes it with OpenAI's `cl100k_base` tokenizer, encrypts the token stream with a password-derived key, and stores the ciphertext as a classical Gödel number:

```
N = 2^(b₀+1) · 3^(b₁+1) · 5^(b₂+1) · … · pₙ₋₁^(bₙ₋₁+1)
```

where `b₀ … bₙ₋₁` are the bytes of the encrypted payload (ciphertext followed by a Poly1305 authentication tag).

This started as a "Gödel cipher" snippet with several bugs and a fatal design flaw: it was not actually encrypted. This repository is the fixed, tested rewrite.

---

## Why the original was broken — and what changed

| # | Original problem | Fix in this repo |
|---|---|---|
| 1 | Did not compile with current `tiktoken-rs` (`decode` expects `&[u32]`, not `Vec<u32>`). | Correct API usage; builds against `tiktoken-rs` 0.12. |
| 2 | Messages over 256 tokens encoded successfully but **could never be decoded** (encode used `tokens.len().max(256)` primes, decode hard-coded 256). | No fixed prime pool. Encode and decode stream primes dynamically; a 300-token message round-trips. |
| 3 | **A wrong key was never detected.** Both sides used the same 256-prime set, so any key "decoded" to a plausible-looking permutation of the tokens with exit code 0. | Real AEAD (XChaCha20-Poly1305). A wrong password or any modified byte fails authentication and exits non-zero with a clear error. |
| 4 | **It was not encryption.** The key only decided which prime carried which token; every exponent was a plaintext token ID. Anyone could trial-divide the file by small primes and recover all tokens as an anagram. | The token stream is encrypted first. The Gödel number encodes *ciphertext* bytes, which are indistinguishable from random data without the key. |
| 5 | **Huge files and slow decoding.** Exponents were token IDs up to ~100,000, producing multi-megabyte integers and quadratic decode times. | Exponents are ciphertext bytes + 1 (1–256) and the decoder removes factors in `p^16` chunks. A 10-token sentence is ~2.9 KB and decrypts in ~0.1 s (was ~140 KB / 0.44 s); 40 tokens is ~12 KB / 0.12 s (was ~550 KB / 6.4 s). |
| 6 | Whitespace was trimmed from messages/keys; keys were echoed; decode could panic on bad tokens; messages were single-line only. | Whitespace preserved verbatim; password input hidden on a terminal; all parsing errors reported cleanly; piped multi-line input and `--message-file` supported. |

---

## How it works

```
text
  │  cl100k_base tokenizer (tiktoken-rs)
  ▼
token IDs ──► unsigned LEB128 varints
  │
  │  Argon2id(password, random 16-byte salt) → 32-byte key
  │  XChaCha20-Poly1305(key, random 24-byte nonce)
  ▼
ciphertext ‖ 16-byte Poly1305 tag   (bytes b₀ … bₙ₋₁)
  │  classical Gödel numbering: N = ∏ pᵢ^(bᵢ+1)
  ▼
header ‖ big-endian N                (the .godel file)
```

Decoding reverses the pipeline:

1. Read magic, salt, nonce, and the big-endian Gödel number `N`.
2. Divide `N` by successive primes to recover the ciphertext bytes (rejecting non-canonical numbers, exponents above 256, and anything over the symbol limit).
3. Derive the key with Argon2id and decrypt/authenticate with XChaCha20-Poly1305.
4. Parse the token varints and detokenize back to text.

The empty message is valid: its ciphertext is just the 16-byte tag.

---

## File format (v1)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic `GODELC01` (includes format version) |
| 8 | 16 | Random Argon2id salt |
| 24 | 24 | Random XChaCha20-Poly1305 nonce |
| 48 | variable | Gödel number `N`, big-endian, no leading zero bytes |

Fixed parameters: Argon2id with the crate defaults (19 MiB memory, 2 iterations, 1 lane, 32-byte key); XChaCha20-Poly1305 (256-bit key, 192-bit nonce, 128-bit tag); `cl100k_base` tokenizer.

---

## Install & build

Requires Rust with edition 2024 support (tested with Rust 1.100.1).

```sh
cargo build --release
# binary: target/release/cypher (target\release\cypher.exe on Windows)
```

Or install it into Cargo's bin directory:

```sh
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

```sh
$ cypher encode message.godel
Enter secret key:            # hidden, not echoed
Enter message: The quick brown fox jumps over the lazy dog.
Encoded 10 tokens in 103.9ms
Saved 2878 bytes to message.godel

$ cypher decode message.godel
Enter secret key:
Decoded 10 tokens in 99.6ms
Message: The quick brown fox jumps over the lazy dog.
```

### Piped / scripted

When stdin is not a terminal there are no prompts:

- `encode`: the **first line** is the secret key; **everything after it** (verbatim, including newlines and spaces) is the message.
- `decode`: the first line is the secret key.

```sh
printf 'my-secret-key\nThe quick brown fox jumps over the lazy dog.\n' | cypher encode message.godel
printf 'my-secret-key\n' | cypher decode message.godel
```

Wrong password or tampered file:

```sh
$ printf 'wrong-key\n' | cypher decode message.godel
Error: wrong secret key or corrupted file
# exit code 1, no plaintext printed
```

### Message from a file

Useful for long or multi-line messages. The key is still read from the terminal (or the first line of piped stdin):

```sh
cypher encode letter.godel --message-file letter.txt
```

---

## Limits and performance

The Gödel number is inherently an exponential-size framing (~190 bytes on disk per ciphertext byte), so Cypher is intentionally limited to small messages.

- **Limit:** 1024 ciphertext symbols (1008 bytes of serialized tokens + 16-byte tag). Messages beyond the limit are rejected *before* anything is written.
- In practice that is roughly 400–500 English tokens (about 1.5–2 KB of text); the exact amount depends on each token's varint size.

Measured on Windows 11, Rust 1.100.1, `--release`:

| Message | Tokens | File size | Encode | Decode |
|---|---:|---:|---:|---:|
| The quick brown fox jumps over the lazy dog. | 10 | 2,878 B | ~104 ms | ~100 ms |
| 40-token paragraph about Gödel numbering | 40 | 12,347 B | ~98 ms | ~124 ms |
| Cypher explanation repeated 4× | 112 | 33,418 B | ~114 ms | ~268 ms |
| "the the …" × 300 (regression test for the 256-token bug) | 300 | 102,362 B | ~195 ms | ~1.28 s |
| 1024 random symbols (worst case, benchmark) | — | ~185 KB | ~0.32 s | ~3.4 s |

Short-message time is dominated by Argon2id (~19 MiB, 2 iterations); decoding grows roughly quadratically with the number of symbols because of big-integer division. File sizes vary by a few hundred bytes from run to run because the ciphertext bytes — and therefore the Gödel exponents — are random.

---

## Security notes

- **What you get:** password-based encryption with a random salt and nonce per file (so encrypting the same message twice gives different files), authenticated integrity of the whole ciphertext and number, and an explicit failure on wrong passwords or modified files.
- **What is public:** the magic/salt/nonce header and the Gödel number itself. The file size leaks the approximate length of the message; the plaintext contents do not.
- **Password strength matters.** There is no separate password verifier; security rests on Argon2id (19 MiB, t=2) and your password. Use a strong passphrase. For higher-value data, consider raising Argon2id parameters in `src/cipher.rs`.
- **Not a storage format.** The ~190× size expansion and super-linear decode time are consequences of Gödel numbering; this project is educational/experimental and has not been independently audited.

---

## Testing

```sh
cargo test
```

41 tests: 28 unit tests (library) + 13 end-to-end CLI tests.

- **Gödel numbering** (`src/godel.rs`): known small values, prime generation, round-trips including boundary bytes `0`/`255`, rejection of zero, gaps in prime factors, exponents over 256, and the symbol limit.
- **Token serialization** (`src/tokens.rs`): LEB128 known encodings, all common cl100k ID ranges, empty stream, truncated varints, `u32` overflow, invalid IDs.
- **Cipher** (`src/cipher.rs`): round-trips (short, empty, whitespace, multi-line, Unicode/Romanian, `<|endoftext|>`, **300 tokens**), wrong-password rejection, empty password, fresh salt/nonce per call, tampering in magic/salt/nonce/number body, structural errors, oversized-message rejection, header layout.
- **CLI** (`tests/cli.rs`): real binary with piped stdin — round-trips, whitespace and multi-line verbatim preservation, whitespace-containing passwords, empty message, Unicode, 300-token regression, wrong password, tampered/truncated file, message-too-long without writing output, `--message-file`, empty key, usage/help, ciphertext randomization.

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
│   ├── demo.ps1          # end-to-end walkthrough
│   └── run-tests.ps1     # fmt + clippy + test + release build
├── src/
│   ├── main.rs           # CLI (interactive + piped + --message-file)
│   ├── lib.rs            # public exports
│   ├── cipher.rs         # Argon2id + XChaCha20-Poly1305 + file format
│   ├── godel.rs          # Gödel encoding/decoding and primes
│   └── tokens.rs         # cl100k token IDs <-> LEB128 varints
└── tests/
    └── cli.rs            # end-to-end binary tests
```

### Library use

```rust
use cypher::{decrypt_file, encrypt_text};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let enc = encrypt_text("my-secret-key", "The quick brown fox")?;
    std::fs::write("message.godel", &enc.data)?;

    let dec = decrypt_file("my-secret-key", &enc.data)?;
    assert_eq!(dec.text, "The quick brown fox");
    Ok(())
}
```
