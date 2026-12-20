//! Compact serialization of `cl100k_base` token IDs as unsigned LEB128 varints.

use std::fmt;

/// Highest `cl100k_base` token ID, including special tokens (`<|endofprompt|>`).
pub const MAX_TOKEN_ID: u32 = 100_276;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// A varint ended in the middle of the byte stream.
    Truncated,
    /// A varint does not fit in a `u32`.
    Overflow,
    /// A decoded value is not a valid cl100k_base token ID.
    InvalidToken(u32),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenError::Truncated => write!(f, "token stream ends in the middle of a varint"),
            TokenError::Overflow => write!(f, "token varint overflows a 32-bit integer"),
            TokenError::InvalidToken(id) => write!(f, "invalid cl100k_base token ID {id}"),
        }
    }
}

impl std::error::Error for TokenError {}

/// Serializes token IDs as unsigned LEB128 varints (1–3 bytes each for cl100k).
pub fn encode_tokens(tokens: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tokens.len() * 2);
    for &token in tokens {
        let mut value = token;
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }
    out
}

/// Parses unsigned LEB128 varints back into validated token IDs.
pub fn decode_tokens(bytes: &[u8]) -> Result<Vec<u32>, TokenError> {
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        let mut value: u32 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = *bytes.get(index).ok_or(TokenError::Truncated)?;
            index += 1;
            let low = u32::from(byte & 0x7f);
            if shift > 28 || (shift == 28 && low > 0x0f) {
                return Err(TokenError::Overflow);
            }
            value |= low << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        if value > MAX_TOKEN_ID {
            return Err(TokenError::InvalidToken(value));
        }
        out.push(value);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_common_ids() {
        let tokens = [
            0u32, 1, 13, 279, 127, 128, 1820, 16383, 16384, 50_000, 100_255, 100_276,
        ];
        let bytes = encode_tokens(&tokens);
        assert_eq!(decode_tokens(&bytes).unwrap(), tokens);
    }

    #[test]
    fn known_varint_encodings() {
        assert_eq!(encode_tokens(&[0]), vec![0x00]);
        assert_eq!(encode_tokens(&[127]), vec![0x7f]);
        assert_eq!(encode_tokens(&[128]), vec![0x80, 0x01]);
        assert_eq!(encode_tokens(&[300]), vec![0xac, 0x02]);
        assert_eq!(encode_tokens(&[16_384]), vec![0x80, 0x80, 0x01]);
    }

    #[test]
    fn empty_stream() {
        assert_eq!(encode_tokens(&[]), Vec::<u8>::new());
        assert_eq!(decode_tokens(&[]).unwrap(), Vec::<u32>::new());
    }

    #[test]
    fn rejects_truncated_trailing_continuation() {
        assert_eq!(decode_tokens(&[0x80]), Err(TokenError::Truncated));
        assert_eq!(decode_tokens(&[0x01, 0x80]), Err(TokenError::Truncated));
    }

    #[test]
    fn rejects_u32_overflow() {
        // Five bytes with the last low nibble above 0x0f overflows u32.
        assert_eq!(
            decode_tokens(&[0xff, 0xff, 0xff, 0xff, 0x1f]),
            Err(TokenError::Overflow)
        );
        // Six-byte varint with continuation is always out of range.
        assert_eq!(
            decode_tokens(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
            Err(TokenError::Overflow)
        );
    }

    #[test]
    fn rejects_ids_above_cl100k_range() {
        // 100_277 is just above the highest cl100k special token.
        let bytes = encode_tokens(&[100_277]);
        assert_eq!(
            decode_tokens(&bytes),
            Err(TokenError::InvalidToken(100_277))
        );
    }
}
