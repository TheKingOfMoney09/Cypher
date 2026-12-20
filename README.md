# Cypher

**A key-scrambled Gödel cipher: every password decodes, and a different password gives a different message — all as text.**

Cypher takes a message, tokenizes it with OpenAI's `cl100k_base` tokenizer, scrambles the token order with a password-derived permutation, and frames the result as a classical Gödel number:

```
N = 2^(b₀+1) · 3^(b₁+1) · 5^(b₂+1) · … · pₙ₋₁^(bₙ₋₁+1)
```

where `b₀ … bₙ₋₁` are the bytes of the permuted token stream (each token ID written as an LEB128 varint).

The payload (magic header + random salt + Gödel number) can be handed around **entirely as text — no file needed**:

- **Giant number** — one decimal integer, thousands of digits long.
- **Base64** — the same payload bytes as standard Base64 text.

The CLI has text-only modes (`encode-number`, `encode-base64`, `decode-number`, `decode-base64`), and the Python GUI works only with text boxes — it never reads or saves files. Optional binary `.godel` file modes are still available from the CLI.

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
| 7 | Output was only a `.godel` file instead of the giant number the idea promised. | Text-first: the payload is exposed as a giant decimal number or Base64 text, with copy/paste in the GUI and text-only CLI modes. File modes remain as an option. |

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
payload = header "GODELC02" ‖ salt(16) ‖ big-endian N
  │
  ├─ giant decimal number   (payload as a big-endian integer, base 10)
  ├─ Base64 text            (standard padded Base64 of the payload)
  └─ optional binary .godel file
```

Decoding reverses the pipeline:

1. Turn the input (decimal number, Base64 text, or raw file bytes) back into the payload bytes; read magic, salt, and the big-endian Gödel number `N`.
2. Divide `N` by successive primes to recover the varint bytes (rejecting non-canonical numbers, exponents above 256, and anything over the symbol limit).
3. Parse the varints into permuted token IDs.
4. Derive the same permutation `π` from the password and salt and invert it.
5. Detokenize with `cl100k_base` (lossy UTF-8 so even a scrambled byte order becomes text).

With the **correct** password, step 4 restores the original order exactly. With a **different** password, a different `π` is generated, so the same tokens land in different positions and detokenize to a different message. Decoding succeeds either way.

### How many different messages?

For a message of `n` distinct tokens there are `n!` possible token orders. A 10-token sentence has 3,628,800 arrangements; 14 distinct tokens gives 87,178,291,200 (~87 billion) arrangements. The password and random salt select which permutation the ciphertext stores; any password selects a different inverse, so the same payload can decode to a different arrangement under each key.

Two limits are mathematical, not bugs:

- Messages with **0 or 1 token** (empty text or a single token) have only one arrangement, so every password gives the same text.
- Messages whose tokens are **all identical** (for example `"the the the"`) also have only one distinct arrangement.

The empty message is valid: its ciphertext token bytes are empty, so `N = 1`.

---

## Text encodings (no files)

Both text forms are just different ways to write the **same payload bytes** (`GODELC02` + 16-byte salt + big-endian Gödel number `N`), so either one is self-contained and can be decoded back to the payload:

- **Giant number:** the payload read as one big-endian unsigned integer in base 10. The first byte is the magic byte `G` (`0x47`), which is nonzero, so converting back to bytes restores the payload exactly. A 10-token sentence is roughly 3,300–3,600 decimal digits.
- **Base64:** standard padded Base64 of the payload bytes. A 10-token sentence is roughly 1,900–2,000 characters (compact, easy to paste anywhere).

When decoding from text, spaces, tabs, and line wraps are ignored, so a giant number or Base64 string can be wrapped across lines. A decimal number may also have leading zeros. Anything else that is not valid decimal digits / valid Base64 is rejected with a clear error.

These are framings, not encryption layers: Base64 is trivially decoded and the decimal number is trivially converted back to bytes. The password protection is the token permutation described above, with the same limitations noted under [Security notes](#security-notes).

---

## Payload format (v2)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic `GODELC02` (includes format version) |
| 8 | 16 | Random Argon2id salt |
| 24 | variable | Gödel number `N`, big-endian, no leading zero bytes |

Fixed parameters: Argon2id with the crate defaults (19 MiB memory, 2 iterations, 1 lane, 32-byte output) as the ChaCha20 seed; ChaCha20 RNG with Fisher–Yates and rejection sampling; `cl100k_base` tokenizer.

The salt is random for every encryption and is part of the payload (and therefore inside both text forms). Encrypting the same message with the same password twice therefore gives different payloads, different numbers, different Base64 text, and a different permutation of the tokens each time.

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
cypher encode-number
cypher encode-base64
cypher decode-number
cypher decode-base64
cypher encode <output_file> [--message-file <path>]   # optional file mode
cypher decode <input_file>                            # optional file mode
cypher --help
```

### Text only (no files)

These modes never create or read files. They are designed for pipes, scripts, and the GUI.

**Piped input protocol** (when stdin is not a terminal):

- `encode-number` / `encode-base64`: the **first line** is the secret key; **everything after it** (verbatim, including newlines and spaces) is the message.
- `decode-number` / `decode-base64`: the **first line** is the secret key; **everything after it** is the encoded text (line wraps/spaces are ignored).
- Encoded text goes to **stdout**; token count and timing go to **stderr**.
- Decoded text goes to **stdout** exactly as originally written when piped (no extra trailing newline); token count and timing go to **stderr**.

```powershell
cd E:\Claude\Cypher
$exe = ".\target\release\cypher.exe"

# Giant number
$number = "my-secret-key`nThe quick brown fox jumps over the lazy dog." | & $exe encode-number
"$number" | Select-Object -First 1 | ForEach-Object { $_.Substring(0, 60) + "..." }
"my-secret-key`n$number" | & $exe decode-number
# The quick brown fox jumps over the lazy dog.

# Wrong key still decodes, to a different arrangement (exit code 0)
"wrong-key`n$number" | & $exe decode-number
#  quickThe jumps. the brown fox over lazy dog

# Base64
$b64 = "my-secret-key`nThe quick brown fox jumps over the lazy dog." | & $exe encode-base64
"my-secret-key`n$b64" | & $exe decode-base64
"wrong-key`n$b64"     | & $exe decode-base64   # different message, exit 0
```

Or pipe directly without variables:

```powershell
"my-secret-key`nThe quick brown fox jumps over the lazy dog." | .\target\release\cypher.exe encode-number
"my-secret-key`n<paste giant number here>" | .\target\release\cypher.exe decode-number
"my-secret-key`n<paste Base64 text here>"  | .\target\release\cypher.exe decode-base64
```

On Unix shells:

```sh
printf 'my-secret-key\nThe quick brown fox jumps over the lazy dog.\n' | cypher encode-number
printf 'my-secret-key\n%s\n' "$number" | cypher decode-number
printf 'my-secret-key\n%s\n' "$base64" | cypher decode-base64
```

In an interactive terminal, the text modes prompt for the secret key (hidden) and message; the decode modes also prompt for the encoded text. Very large numbers are easier to move around with the GUI or a pipe than by typing into a console line.

Only malformed input (invalid decimal digits, invalid Base64, truncated payload, bad magic, non-canonical Gödel number, invalid varints, over-limit message) produces an error and a non-zero exit code.

### Quick GUI (text only)

`scripts/cypher_gui.py` is a small Tkinter front-end for the compiled binary. It needs no third-party packages — only Python 3 with the standard `tkinter` module and a built `cypher` executable. **It never reads or writes files**; everything happens in text boxes.

```powershell
# from the project folder
python scripts\cypher_gui.py
# or, on Windows, without a console window:
pythonw scripts\cypher_gui.py
```

- Enter the shared **secret key** at the top (hidden with a **Show** toggle).
- **Giant Number** tab: type/paste the message, click **Encode to number ▸** to get the giant decimal integer in the lower text box. To decode, paste a number into the lower box and click **◂ Decode number to message**.
- **Base64** tab: same workflow with Base64 text.
- **Copy message** / **Copy number** / **Copy Base64** buttons put the text on the clipboard. The encoded boxes are editable so you can paste a number or Base64 string in for decoding.
- The correct key restores the original message; a different key still decodes, to a different arrangement of the tokens.
- Shortcuts: `Ctrl+Enter` encodes the current tab, `Ctrl+Shift+Enter` decodes the current tab.
- The GUI uses the first `cypher.exe` it finds under `target\release`, `target\debug`, or on `PATH`. Set the `CYPHER_BIN` environment variable to point at a specific executable.

If the binary has not been built yet, the GUI reports that and tells you to run `cargo build --release`.

### Optional file mode

The original binary `.godel` file workflow is still available from the CLI. In piped mode, `encode` reads the first stdin line as the secret key and everything after it as the message; `decode` reads the first line as the key. In a terminal, the key is read with hidden input.

```powershell
# Encode to a binary .godel file
.\target\release\cypher.exe encode message.godel
"my-secret-key`nThe quick brown fox jumps over the lazy dog." | .\target\release\cypher.exe encode message.godel

# Decode a binary .godel file (prints timing and "Message: ...")
.\target\release\cypher.exe decode message.godel
"my-secret-key" | .\target\release\cypher.exe decode message.godel

# Message from a UTF-8 file (key still from terminal or first stdin line)
.\target\release\cypher.exe encode letter.godel --message-file letter.txt
```

A binary `.godel` file is exactly the payload bytes from [Payload format (v2)](#payload-format-v2). You can convert one to text by reading its bytes as a giant decimal integer or Base64-encoding them, and vice versa.

---

## Limits and performance

The Gödel number is inherently an exponential-size framing (~180 bytes on disk per symbol), so Cypher is intentionally limited to small messages.

- **Limit:** 1024 symbols (bytes of the serialized token stream). Messages beyond the limit are rejected *before* anything is written or printed.
- In practice this is roughly 400–600 English tokens, depending on each token's varint size.
- Text sizes: decimal digits ≈ payload bytes × 2.41; Base64 characters ≈ payload bytes × 4/3.

Measured on Windows 11, Rust 1.100.1, `--release` (payload bytes are the same for file, number, and Base64 forms):

| Message | Tokens | Payload size | Approx. giant number | Approx. Base64 | Encode | Decode |
|---|---:|---:|---:|---:|---:|---:|
| The quick brown fox jumps over the lazy dog. | 10 | ~1,400–1,500 B | ~3,400–3,600 digits | ~1,900–2,000 chars | ~110 ms | ~105 ms |
| 40-token paragraph about Gödel numbering | 40 | 7,811 B | ~18,800 digits | ~10,416 chars | ~112 ms | ~113 ms |
| Cypher explanation repeated 4× | 112 | 27,822 B | ~67,000 digits | ~37,096 chars | ~107 ms | ~223 ms |
| "the the …" × 300 (regression test for the 256-token bug) | 300 | 60,491 B | ~145,700 digits | ~80,656 chars | ~150 ms | ~634 ms |
| 1024 random symbols (worst case, benchmark) | — | ~185 KB | ~445,000 digits | ~247,000 chars | ~0.3 s | ~3.4 s |

Short-message time is dominated by Argon2id (~19 MiB, 2 iterations); decoding grows roughly quadratically with the number of symbols because of big-integer division. Text modes use the same core; parsing a very long decimal number adds a little time on the giant-number path. Sizes and digit counts vary from run to run because the random salt selects a different permutation, changing the varint bytes and Gödel exponents.

---

## Security notes

This project does what the original idea asked for, and it is important to be precise about what that means:

- **The password does not gate decoding.** Any structurally valid payload decodes under any password; there is no authentication tag and no integrity check. That is deliberate and required for "a different key gives a different message".
- **What the password hides is token order.** The permutation is derived from `Argon2id(password, salt)` and a random salt, and only the right password restores the real order. A wrong password produces a different permutation, which detokenizes to a different arrangement of the same tokens.
- **The token multiset is not secret.** Anyone can turn the Base64 or decimal text back into bytes, factor the Gödel number, and recover the permuted token IDs — hence which tokens appear in the message and in what scrambled order — without any password. This is a transposition/permutation obfuscation, not modern encryption. Strong confidentiality and "every wrong key yields a valid different message" cannot both hold for the same ciphertext unless you use something like honey encryption over a plausible-message distribution.
- **Text forms are not extra protection.** Base64 and the giant decimal number carry the same bytes as the binary payload; converting between them is trivial and hides nothing.
- **No tamper detection.** Modifying the salt simply changes the permutation; modifying the number either produces a different token stream or fails structural validation (non-canonical number, invalid varint). Neither is reported as tampering.
- **Argon2id (19 MiB, t=2) slows password guessing**, but it does not fix the fundamental transposition weakness above.
- **Random salt** means encrypting the same message twice never produces the same payload, number, or Base64 text.
- **Not for secrets.** This is an educational/experimental implementation of the original Gödel-number cipher idea and has not been independently audited. Do not use it to protect sensitive data.

---

## Testing

```powershell
cargo test
```

61 tests: 37 unit tests (library) + 24 end-to-end CLI tests.

- **Gödel numbering** (`src/godel.rs`): known small values, prime generation, round-trips including boundary bytes `0`/`255`, rejection of zero, gaps in prime factors, exponents over 256, and the symbol limit.
- **Token serialization** (`src/tokens.rs`): LEB128 known encodings, all common cl100k ID ranges, empty stream, truncated varints, `u32` overflow, invalid IDs.
- **Cipher** (`src/cipher.rs`): round-trips (short, empty, whitespace, multi-line, Unicode/Romanian, `<|endoftext|>`, **300 tokens**), wrong password decodes to a different message, same wrong key is deterministic, different wrong keys give different messages, wrong password on Unicode still decodes, fresh salt/ciphertext per call, salt-independent round-trips, structural errors (truncation, bad magic, zero number, prime gap, odd/non-canonical number), oversized-message rejection, header layout; plus text encodings: giant-number and Base64 round-trips, wrong keys via text, line-wrapped/padded decimal input, line-wrapped Base64, whitespace/Unicode/empty round-trips via both forms, and malformed decimal/Base64 rejection.
- **CLI** (`tests/cli.rs`): real binary with piped stdin — file-mode round-trips, wrong-key behavior, corruption handling, `--message-file`, usage/help; plus text modes: `encode-number`/`decode-number` and `encode-base64`/`decode-base64` round-trips, giant-number output, wrong-key different-message exits 0, wrapped input, multi-line/Unicode/empty preservation, 300-token Base64, malformed text rejection, empty-key/extra-argument rejection, and a test that text modes create no files.

Helper scripts:

```powershell
# run formatting check, clippy, tests and a release build
powershell -ExecutionPolicy Bypass -File scripts/run-tests.ps1

# text-only end-to-end demo: giant number, Base64, wrong-key behavior (no files created)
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
│   ├── cypher_gui.py     # quick text-only Tkinter GUI front-end
│   ├── demo.ps1          # text-only end-to-end walkthrough
│   └── run-tests.ps1     # fmt + clippy + test + release build
├── src/
│   ├── main.rs           # CLI (text modes + optional file modes)
│   ├── lib.rs            # public exports
│   ├── cipher.rs         # permutation, payload format, number/Base64 text helpers
│   ├── godel.rs          # Gödel encoding/decoding and primes
│   └── tokens.rs         # cl100k token IDs <-> LEB128 varints
└── tests/
    └── cli.rs            # end-to-end binary tests
```

### Library use

```rust
use cypher::{decrypt_base64, decrypt_number, encrypt_text};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let original = "The quick brown fox jumps over the lazy dog.";
    let enc = encrypt_text("my-secret-key", original)?;

    // Giant decimal number as text.
    let number_text = enc.to_number();
    let right = decrypt_number("my-secret-key", &number_text)?;
    assert_eq!(right.text, original);
    let wrong = decrypt_number("wrong-key", &number_text)?; // still succeeds
    assert_ne!(wrong.text, original);                     // different arrangement

    // Base64 as text.
    let base64_text = enc.to_base64();
    let right = decrypt_base64("my-secret-key", &base64_text)?;
    assert_eq!(right.text, original);

    // Raw payload bytes (what the optional .godel file stores).
    let bytes = enc.data;

    Ok(())
}
```
