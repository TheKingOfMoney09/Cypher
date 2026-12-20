//! Cypher — authenticated encryption framed as Gödel numbers.
//!
//! Pipeline:
//! 1. Text is tokenized with the `cl100k_base` BPE tokenizer.
//! 2. The token stream is serialized compactly (LEB128 varints).
//! 3. The bytes are encrypted and authenticated with XChaCha20-Poly1305 using
//!    a key derived from the password via Argon2id and a random salt.
//! 4. The resulting ciphertext bytes `b_0..b_{n-1}` are mapped to the
//!    classical Gödel number `N = 2^(b_0+1) * 3^(b_1+1) * 5^(b_2+1) * ...`.
//!
//! Confidentiality and integrity come from the AEAD layer. The Gödel number is
//! only a (deliberately inefficient) reversible encoding of the ciphertext.

pub mod cipher;
pub mod godel;
pub mod tokens;

pub use cipher::{Decrypted, Encrypted, Error, MAX_CIPHERTEXT_SYMBOLS, decrypt_file, encrypt_text};
