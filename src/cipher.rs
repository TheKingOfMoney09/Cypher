//! Key-dependent token permutation framed as a Gödel number.
//!
//! File layout (v2):
//!
//! ```text
//! offset  size  field
//! 0       8     magic "GODELC02"
//! 8       16    Argon2id salt
//! 24      ...   Gödel number N, big-endian, no leading zero bytes
//! ```
//!
//! The plaintext is tokenized with `cl100k_base`, its tokens are permuted with
//! a password-derived permutation, and the permuted token IDs are serialized
//! as LEB128 varints. `N` encodes those bytes as `∏ pᵢ^(bᵢ+1)`.
//!
//! Decoding always succeeds for a structurally valid file. The password only
//! determines the permutation: the right password restores the original token
//! order, while any other password decodes the same tokens in a different
//! order — a different message. There is no authentication step and no
//! rejection of wrong keys.

use crate::godel::{self, GodelError};
use crate::tokens::{self, TokenError};
use argon2::Argon2;
use chacha20::ChaCha20Rng;
use num_bigint::BigUint;
use rand_core::{Rng, SeedableRng};
use std::fmt;
use tiktoken_rs::cl100k_base;
use zeroize::Zeroizing;

/// Magic header including the format version.
pub const MAGIC: &[u8; 8] = b"GODELC02";
pub const SALT_LEN: usize = 16;
pub const HEADER_LEN: usize = MAGIC.len() + SALT_LEN;
/// Maximum number of symbols (bytes of the serialized token stream) in the
/// Gödel number.
///
/// This bounds file size and decode time. 1024 symbols decode in roughly
/// 3–4 seconds on the reference machine and produce a ~185 KB number.
pub const MAX_CIPHERTEXT_SYMBOLS: usize = 1024;
/// Maximum serialized token-stream size.
pub const MAX_TOKEN_BYTES: usize = MAX_CIPHERTEXT_SYMBOLS;
/// Argon2id output length in bytes (also the ChaCha20 seed length).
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
    /// The file is shorter than the 24-byte header.
    Truncated,
    /// The magic header is missing or has an unsupported version.
    BadMagic,
    /// The Gödel number section is invalid or implausibly large.
    InvalidNumber(GodelError),
    /// The decoded token stream is malformed.
    InvalidTokens(TokenError),
    /// The tokenizer could not be initialized.
    TokenizerInit,
    /// The decoded tokens could not be detokenized.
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

/// Derives the 32-byte permutation seed from the password and salt with
/// Argon2id (default parameters: 19 MiB memory, 2 iterations, 1 lane).
fn derive_key(password: &str, salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|_| Error::KeyDerivation)?;
    Ok(key)
}

/// Builds a password-dependent permutation of `0..len` with Fisher–Yates.
///
/// The RNG is ChaCha20 seeded with the Argon2id output. The salt is random per
/// encryption, so the same password and message produce a fresh permutation
/// (and therefore a different file) each time.
fn permutation(key: &[u8; KEY_LEN], len: usize) -> Vec<usize> {
    let mut perm: Vec<usize> = (0..len).collect();
    if len < 2 {
        return perm;
    }
    let mut rng = ChaCha20Rng::from_seed(*key);
    for i in (1..len).rev() {
        let j = random_below(&mut rng, i + 1);
        perm.swap(i, j);
    }
    perm
}

/// Uniform random integer in `0..bound`, using rejection sampling to avoid
/// modulo bias.
fn random_below<R: Rng>(rng: &mut R, bound: usize) -> usize {
    debug_assert!(bound > 0);
    let bound = bound as u64;
    let zone = u64::MAX - (u64::MAX % bound);
    loop {
        let value = rng.next_u64();
        if value < zone {
            return (value % bound) as usize;
        }
    }
}

/// Scrambles `plaintext` under `password` and returns the Cypher file bytes.
///
/// A fresh random 16-byte salt is generated for every call. Any password can
/// be used; using a different password simply produces a different scrambled
/// token order for the same message.
pub fn encrypt_text(password: &str, plaintext: &str) -> Result<Encrypted, Error> {
    let bpe = cl100k_base().map_err(|_| Error::TokenizerInit)?;
    let tokens = bpe.encode_with_special_tokens(plaintext);

    // Varint length depends only on the multiset of token IDs, not their order,
    // so the size check can happen before the expensive key derivation.
    let serialized_len: usize = tokens
        .iter()
        .map(|&t| {
            let mut value = t;
            let mut bytes = 1;
            while value >= 0x80 {
                value >>= 7;
                bytes += 1;
            }
            bytes
        })
        .sum();
    if serialized_len > MAX_TOKEN_BYTES {
        return Err(Error::MessageTooLong {
            bytes: serialized_len,
            limit: MAX_TOKEN_BYTES,
        });
    }

    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;

    let key = derive_key(password, &salt)?;
    let perm = permutation(&key, tokens.len());
    let permuted: Vec<u32> = perm.iter().map(|&index| tokens[index]).collect();
    let token_bytes = tokens::encode_tokens(&permuted);

    let number = godel::encode_symbols(&token_bytes);
    let number_bytes = number.to_bytes_be();

    let mut data = Vec::with_capacity(HEADER_LEN + number_bytes.len());
    data.extend_from_slice(MAGIC);
    data.extend_from_slice(&salt);
    data.extend_from_slice(&number_bytes);

    Ok(Encrypted {
        data,
        token_count: tokens.len(),
    })
}

/// Decodes a Cypher file under `password`.
///
/// A structurally valid file always decodes. With the password used to encrypt
/// it, the original text is returned. With any other password, the same tokens
/// are returned in a different order — a different message — rather than an
/// error. Only malformed inputs (truncated file, bad magic, non-canonical
/// Gödel number, invalid varints) are rejected.
pub fn decrypt_file(password: &str, file: &[u8]) -> Result<Decrypted, Error> {
    if file.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    if &file[..MAGIC.len()] != MAGIC {
        return Err(Error::BadMagic);
    }

    let salt: [u8; SALT_LEN] = file[MAGIC.len()..HEADER_LEN]
        .try_into()
        .map_err(|_| Error::Truncated)?;
    let number_bytes = &file[HEADER_LEN..];
    if number_bytes.is_empty() || number_bytes[0] == 0 {
        return Err(Error::InvalidNumber(GodelError::NotCanonical));
    }

    let number = BigUint::from_bytes_be(number_bytes);
    let token_bytes =
        godel::decode_symbols(number, MAX_CIPHERTEXT_SYMBOLS).map_err(Error::InvalidNumber)?;
    let permuted = tokens::decode_tokens(&token_bytes).map_err(Error::InvalidTokens)?;

    let key = derive_key(password, &salt)?;
    let perm = permutation(&key, permuted.len());

    // Encode stored `permuted[pos] = original[perm[pos]]`; undo that here.
    // With a different password `perm` differs, so the same tokens land in
    // different positions and detokenize to a different message.
    let mut tokens = vec![0u32; permuted.len()];
    for (pos, &index) in perm.iter().enumerate() {
        tokens[index] = permuted[pos];
    }

    let bpe = cl100k_base().map_err(|_| Error::TokenizerInit)?;
    let bytes = bpe
        .decode_bytes(&tokens)
        .map_err(|_| Error::TokenDetokenize)?;
    // A permutation of token byte-chunks is not guaranteed to be valid UTF-8
    // (e.g. it can reorder bytes belonging to a multi-byte character), so use
    // lossy conversion to ensure every password decodes to some message.
    let text = String::from_utf8_lossy(&bytes).into_owned();

    Ok(Decrypted {
        text,
        token_count: tokens.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::from_utf8;

    /// Long enough (20 distinct tokens) that two independent random
    /// permutations are different with overwhelming probability.
    const DISTINCT_MESSAGE: &str = "The quick brown fox jumps over the lazy dog while seven wizards quietly pack bright jade boxes.";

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
    fn wrong_password_decodes_to_a_different_message() {
        let enc = encrypt_text("correct-key", DISTINCT_MESSAGE).unwrap();

        let wrong = decrypt_file("wrong-key", &enc.data).expect("wrong key must still decode");
        assert_ne!(wrong.text, DISTINCT_MESSAGE);
        assert_eq!(wrong.token_count, enc.token_count);

        // The same wrong key always gives the same message for the same file.
        let again = decrypt_file("wrong-key", &enc.data).unwrap();
        assert_eq!(again.text, wrong.text);

        // A different wrong key gives a different arrangement again.
        let other = decrypt_file("another-wrong-key", &enc.data).unwrap();
        assert_ne!(other.text, DISTINCT_MESSAGE);
        assert_ne!(other.text, wrong.text);
    }

    #[test]
    fn wrong_password_on_unicode_message_still_decodes() {
        let message = "Săptămâna fructelor și legumelor — 日本語 🚀";
        let enc = encrypt_text("parola", message).unwrap();
        let wrong = decrypt_file("altă-parolă", &enc.data).expect("wrong key must still decode");
        assert!(wrong.token_count == enc.token_count);
        // ASCII tokens can be permuted arbitrarily; UTF-8 chunks may be
        // reordered, so the result is lossily decoded and must be valid text.
        assert!(!wrong.text.is_empty());
    }

    #[test]
    fn empty_password_is_usable_by_library() {
        roundtrip("", "empty password still encrypts");
    }

    #[test]
    fn random_salt_makes_ciphertext_unique() {
        let a = encrypt_text("k", "same message").unwrap();
        let b = encrypt_text("k", "same message").unwrap();
        assert_ne!(a.data, b.data);
        assert_ne!(&a.data[8..24], &b.data[8..24]); // salts differ
    }

    #[test]
    fn every_salt_choice_still_decodes_with_correct_password() {
        // Different encryptions of the same message use different permutations
        // but the correct password always restores the original.
        for _ in 0..4 {
            roundtrip("k", DISTINCT_MESSAGE);
        }
    }

    #[test]
    fn structural_errors_are_reported() {
        assert_eq!(decrypt_file("k", &[]).unwrap_err(), Error::Truncated);
        assert_eq!(
            decrypt_file("k", b"GODELC02short").unwrap_err(),
            Error::Truncated
        );
        let mut bad_magic = encrypt_text("k", "x").unwrap().data;
        bad_magic[7] = b'1';
        assert_eq!(decrypt_file("k", &bad_magic).unwrap_err(), Error::BadMagic);

        // Header + zero number byte(s).
        let mut zero_number = vec![0u8; HEADER_LEN];
        zero_number[..8].copy_from_slice(MAGIC);
        assert_eq!(
            decrypt_file("k", &zero_number).unwrap_err(),
            Error::InvalidNumber(GodelError::NotCanonical)
        );

        // Flipping the last bit of N makes it odd, so the required factor 2 is
        // missing and the number is rejected as non-canonical.
        let enc = encrypt_text("k", "tamper test message").unwrap();
        let mut odd_number = enc.data.clone();
        *odd_number.last_mut().unwrap() ^= 1;
        assert_eq!(
            decrypt_file("k", &odd_number).unwrap_err(),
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
        // Long enough that serialized tokens exceed 1024 bytes.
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
    fn header_is_exactly_magic_salt() {
        let enc = encrypt_text("k", "header layout").unwrap();
        assert_eq!(from_utf8(&enc.data[..8]).unwrap(), "GODELC02");
        assert_eq!(HEADER_LEN, 24);
        // Number bytes never start with zero because the top prime always has
        // exponent >= 1.
        assert_ne!(enc.data[HEADER_LEN], 0);
    }
}
