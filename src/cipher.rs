//! Authenticated encryption framed as a Gödel number.
//!
//! File layout (v1):
//!
//! ```text
//! offset  size  field
//! 0       8     magic "GODELC01"
//! 8       16    Argon2id salt
//! 24      24    XChaCha20-Poly1305 nonce
//! 48      ...   Gödel number N, big-endian, no leading zero bytes
//! ```
//!
//! The plaintext is the varint-serialized `cl100k_base` token stream.
//! `N` encodes the AEAD ciphertext (ciphertext bytes followed by the 16-byte
//! Poly1305 tag).

use crate::godel::{self, GodelError};
use crate::tokens::{self, TokenError};
use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use num_bigint::BigUint;
use std::fmt;
use tiktoken_rs::cl100k_base;
use zeroize::Zeroizing;

/// Magic header including the format version.
pub const MAGIC: &[u8; 8] = b"GODELC01";
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const HEADER_LEN: usize = MAGIC.len() + SALT_LEN + NONCE_LEN;
/// Poly1305 authentication tag length.
pub const TAG_LEN: usize = 16;
/// Maximum number of symbols (ciphertext bytes) in the Gödel number.
///
/// This bounds file size and decode time. 1024 symbols decode in roughly
/// 3–4 seconds on the reference machine and produce a ~185 KB number.
pub const MAX_CIPHERTEXT_SYMBOLS: usize = 1024;
/// Maximum serialized token-stream size before the 16-byte tag is added.
pub const MAX_TOKEN_BYTES: usize = MAX_CIPHERTEXT_SYMBOLS - TAG_LEN;
/// Argon2id output key length in bytes.
const KEY_LEN: usize = 32;

/// Result of [`encrypt_text`].
#[derive(Debug, Clone)]
pub struct Encrypted {
    /// Complete Cypher file bytes (header + big-endian Gödel number).
    pub data: Vec<u8>,
    /// Number of `cl100k_base` tokens in the message.
    pub token_count: usize,
}

/// Result of [`decrypt_file`].
#[derive(Debug, Clone)]
pub struct Decrypted {
    /// Recovered plaintext message.
    pub text: String,
    /// Number of `cl100k_base` tokens in the message.
    pub token_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Serialized tokens would exceed [`MAX_TOKEN_BYTES`].
    MessageTooLong { bytes: usize, limit: usize },
    /// The OS random number generator failed.
    Randomness,
    /// Argon2id key derivation failed.
    KeyDerivation,
    /// The AEAD cipher rejected the input during encryption.
    EncryptionFailed,
    /// Wrong password, or the file was modified/corrupted.
    DecryptionFailed,
    /// The file is shorter than the 48-byte header.
    Truncated,
    /// The magic header is missing or has an unsupported version.
    BadMagic,
    /// The Gödel number section is invalid or implausibly large.
    InvalidNumber(GodelError),
    /// The decrypted token stream is malformed.
    InvalidTokens(TokenError),
    /// The tokenizer could not be initialized.
    TokenizerInit,
    /// The decrypted tokens could not be detokenized.
    TokenDetokenize,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::MessageTooLong { bytes, limit } => write!(
                f,
                "message is too long: its tokens occupy {bytes} bytes, but the limit is {limit} bytes"
            ),
            Error::Randomness => write!(f, "the OS random number generator failed"),
            Error::KeyDerivation => write!(f, "Argon2id key derivation failed"),
            Error::EncryptionFailed => write!(f, "encryption failed"),
            Error::DecryptionFailed => write!(f, "wrong secret key or corrupted file"),
            Error::Truncated => write!(f, "file is truncated (missing Cypher header)"),
            Error::BadMagic => write!(f, "not a Cypher file (bad or unsupported magic header)"),
            Error::InvalidNumber(e) => write!(f, "invalid Gödel number in file: {e}"),
            Error::InvalidTokens(e) => write!(f, "invalid token stream: {e}"),
            Error::TokenizerInit => write!(f, "failed to initialize the cl100k_base tokenizer"),
            Error::TokenDetokenize => write!(f, "failed to detokenize the message"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::InvalidNumber(e) => Some(e),
            Error::InvalidTokens(e) => Some(e),
            _ => None,
        }
    }
}

/// Derives the 32-byte AEAD key from the password and salt with Argon2id
/// (default parameters: 19 MiB memory, 2 iterations, 1 lane).
fn derive_key(password: &str, salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|_| Error::KeyDerivation)?;
    Ok(key)
}

/// Encrypts `plaintext` under `password` and returns the Cypher file bytes.
///
/// A fresh random 16-byte salt and 24-byte nonce are generated for every call.
pub fn encrypt_text(password: &str, plaintext: &str) -> Result<Encrypted, Error> {
    let bpe = cl100k_base().map_err(|_| Error::TokenizerInit)?;
    let tokens = bpe.encode_with_special_tokens(plaintext);
    let token_bytes = tokens::encode_tokens(&tokens);

    if token_bytes.len() > MAX_TOKEN_BYTES {
        return Err(Error::MessageTooLong {
            bytes: token_bytes.len(),
            limit: MAX_TOKEN_BYTES,
        });
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;
    getrandom::fill(&mut nonce_bytes).map_err(|_| Error::Randomness)?;

    let key = derive_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| Error::KeyDerivation)?;
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(&nonce, token_bytes.as_slice())
        .map_err(|_| Error::EncryptionFailed)?;

    let number = godel::encode_symbols(&ciphertext);
    let number_bytes = number.to_bytes_be();

    let mut data = Vec::with_capacity(HEADER_LEN + number_bytes.len());
    data.extend_from_slice(MAGIC);
    data.extend_from_slice(&salt);
    data.extend_from_slice(&nonce_bytes);
    data.extend_from_slice(&number_bytes);

    Ok(Encrypted {
        data,
        token_count: tokens.len(),
    })
}

/// Decrypts and authenticates a Cypher file, recovering the original text.
///
/// Returns [`Error::DecryptionFailed`] if the password is wrong or any byte of
/// the header, number, or ciphertext was modified.
pub fn decrypt_file(password: &str, file: &[u8]) -> Result<Decrypted, Error> {
    if file.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    if &file[..MAGIC.len()] != MAGIC {
        return Err(Error::BadMagic);
    }

    let salt: [u8; SALT_LEN] = file[8..8 + SALT_LEN]
        .try_into()
        .map_err(|_| Error::Truncated)?;
    let nonce_bytes: [u8; NONCE_LEN] = file[8 + SALT_LEN..HEADER_LEN]
        .try_into()
        .map_err(|_| Error::Truncated)?;
    let number_bytes = &file[HEADER_LEN..];
    if number_bytes.is_empty() || number_bytes[0] == 0 {
        return Err(Error::InvalidNumber(GodelError::NotCanonical));
    }

    let number = BigUint::from_bytes_be(number_bytes);
    let ciphertext =
        godel::decode_symbols(number, MAX_CIPHERTEXT_SYMBOLS).map_err(Error::InvalidNumber)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::DecryptionFailed);
    }

    let key = derive_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| Error::KeyDerivation)?;
    let nonce = XNonce::from(nonce_bytes);
    let token_bytes = cipher
        .decrypt(&nonce, ciphertext.as_slice())
        .map_err(|_| Error::DecryptionFailed)?;

    let tokens = tokens::decode_tokens(&token_bytes).map_err(Error::InvalidTokens)?;
    let bpe = cl100k_base().map_err(|_| Error::TokenizerInit)?;
    let text = bpe.decode(&tokens).map_err(|_| Error::TokenDetokenize)?;

    Ok(Decrypted {
        text,
        token_count: tokens.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::from_utf8;

    fn roundtrip(password: &str, message: &str) -> Encrypted {
        let encrypted = encrypt_text(password, message).expect("encrypt");
        let decrypted = decrypt_file(password, &encrypted.data).expect("decrypt");
        assert_eq!(decrypted.text, message);
        assert_eq!(decrypted.token_count, encrypted.token_count);
        encrypted
    }

    #[test]
    fn roundtrip_short_message() {
        let enc = roundtrip(
            "my-secret-key",
            "The quick brown fox jumps over the lazy dog.",
        );
        assert_eq!(enc.token_count, 10);
        assert_eq!(&enc.data[..8], MAGIC);
        assert!(enc.data.len() > HEADER_LEN);
    }

    #[test]
    fn roundtrip_empty_message() {
        roundtrip("k", "");
    }

    #[test]
    fn roundtrip_whitespace_is_preserved() {
        roundtrip("k", "  leading and trailing spaces  ");
        roundtrip("k", "\t tabs\tand newlines\ninside \n");
    }

    #[test]
    fn roundtrip_unicode_and_special_tokens() {
        roundtrip("parola", "Săptămâna fructelor și legumelor — 日本語 🚀");
        roundtrip("k", "hello <|endoftext|> world");
    }

    #[test]
    fn roundtrip_more_than_256_tokens() {
        // 300 tokens: the old decoder refused anything above 256 tokens.
        let message = vec!["the"; 300].join(" ");
        let enc = roundtrip("k", &message);
        assert!(enc.token_count > 256);
    }

    #[test]
    fn wrong_password_is_rejected() {
        let enc = encrypt_text("correct-key", "The quick brown fox").unwrap();
        let err = decrypt_file("wrong-key", &enc.data).unwrap_err();
        assert_eq!(err, Error::DecryptionFailed);
    }

    #[test]
    fn empty_password_is_usable_by_library() {
        roundtrip("", "empty password still encrypts");
    }

    #[test]
    fn random_salt_and_nonce_make_ciphertext_unique() {
        let a = encrypt_text("k", "same message").unwrap();
        let b = encrypt_text("k", "same message").unwrap();
        assert_ne!(a.data, b.data);
        assert_ne!(&a.data[8..24], &b.data[8..24]); // salts differ
        assert_ne!(&a.data[24..48], &b.data[24..48]); // nonces differ
    }

    #[test]
    fn every_tampered_region_is_rejected() {
        let enc = encrypt_text("k", "tamper test message").unwrap();
        let original = enc.data.clone();

        // Flip a bit in the magic.
        let mut bad = original.clone();
        bad[0] ^= 1;
        assert_eq!(decrypt_file("k", &bad).unwrap_err(), Error::BadMagic);

        // Flipping the salt or nonce changes key/nonce, so the AEAD tag fails.
        for index in [8usize, 24] {
            let mut bad = original.clone();
            bad[index] ^= 1;
            assert_eq!(
                decrypt_file("k", &bad).unwrap_err(),
                Error::DecryptionFailed,
                "tampering at byte {index} must fail authentication"
            );
        }

        // Tampering with the Gödel number is rejected either as a malformed
        // number (e.g. flipping the last bit makes it odd, dropping the prime
        // factor 2) or, if it still happens to be canonical, by the AEAD tag.
        for index in [HEADER_LEN, original.len() - 1] {
            let mut bad = original.clone();
            bad[index] ^= 1;
            let err = decrypt_file("k", &bad).unwrap_err();
            assert!(
                matches!(err, Error::InvalidNumber(_) | Error::DecryptionFailed),
                "unexpected error for tampering at byte {index}: {err}"
            );
        }
    }

    #[test]
    fn structural_errors_are_reported() {
        assert_eq!(decrypt_file("k", &[]).unwrap_err(), Error::Truncated);
        assert_eq!(
            decrypt_file("k", b"GODELC01short").unwrap_err(),
            Error::Truncated
        );
        let mut bad_magic = encrypt_text("k", "x").unwrap().data;
        bad_magic[7] = b'2';
        assert_eq!(decrypt_file("k", &bad_magic).unwrap_err(), Error::BadMagic);

        // Header + zero number byte(s).
        let mut zero_number = vec![0u8; HEADER_LEN];
        zero_number[..8].copy_from_slice(MAGIC);
        assert_eq!(
            decrypt_file("k", &zero_number).unwrap_err(),
            Error::InvalidNumber(GodelError::NotCanonical)
        );
    }

    #[test]
    fn number_with_gap_is_reported_as_invalid_number() {
        let mut file = vec![0u8; HEADER_LEN];
        file[..8].copy_from_slice(MAGIC);
        file.extend_from_slice(&[0x09]); // 9 = 3^2 with the prime 2 missing
        assert_eq!(
            decrypt_file("k", &file).unwrap_err(),
            Error::InvalidNumber(GodelError::NotCanonical)
        );
    }

    #[test]
    fn oversized_message_is_rejected() {
        // Long enough that serialized tokens exceed 1008 bytes.
        let message = "word ".repeat(1200);
        let err = encrypt_text("k", &message).unwrap_err();
        match err {
            Error::MessageTooLong { bytes, limit } => {
                assert!(bytes > limit);
                assert_eq!(limit, MAX_TOKEN_BYTES);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn header_is_exactly_magic_salt_nonce() {
        let enc = encrypt_text("k", "header layout").unwrap();
        assert_eq!(from_utf8(&enc.data[..8]).unwrap(), "GODELC01");
        assert_eq!(HEADER_LEN, 48);
        // Number bytes never start with zero because the top prime always has
        // exponent >= 1.
        assert_ne!(enc.data[HEADER_LEN], 0);
    }
}
