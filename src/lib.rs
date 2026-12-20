//! Cypher — a key-scrambled Gödel cipher.
//!
//! Pipeline:
//! 1. Text is tokenized with the `cl100k_base` BPE tokenizer.
//! 2. The token positions are permuted with a password-derived permutation
//!    (Argon2id over the password and a random salt seeds a ChaCha20 RNG,
//!    which drives a Fisher–Yates shuffle).
//! 3. The permuted token IDs are serialized as LEB128 varints.
//! 4. The resulting bytes `b_0..b_{n-1}` are mapped to the classical Gödel
//!    number `N = 2^(b_0+1) * 3^(b_1+1) * 5^(b_2+1) * ...`.
//!
//! The payload (magic, salt, and Gödel number) can be handled as raw bytes,
//! as one giant decimal integer string ([`Encrypted::to_number`],
//! [`decrypt_number`]), or as Base64 text ([`Encrypted::to_base64`],
//! [`decrypt_base64`]) — no file is required.
//!
//! Decoding factors `N` back into bytes, reads the varints, inverts the
//! key-derived permutation, and detokenizes. Every password decodes the
//! payload: the correct password returns the original message, while a
//! different password returns a different arrangement of the same tokens.
//! Wrong passwords are never rejected.

pub mod cipher;
pub mod godel;
pub mod tokens;

pub use cipher::{
    Decrypted, Encrypted, Error, MAX_CIPHERTEXT_SYMBOLS, base64_to_data, data_to_base64,
    data_to_number, decrypt_base64, decrypt_file, decrypt_number, encrypt_text, number_to_data,
};
