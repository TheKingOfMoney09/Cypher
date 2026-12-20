//! Classical Gödel numbering of byte strings.
//!
//! A byte string `b_0, b_1, ..., b_{n-1}` is represented as
//!
//! ```text
//! N = 2^(b_0 + 1) * 3^(b_1 + 1) * 5^(b_2 + 1) * ... * p_{n-1}^(b_{n-1} + 1)
//! ```
//!
//! where `p_i` is the `i`-th prime. Adding 1 avoids zero exponents, so the
//! encoding is canonical: a valid number is divisible by every prime up to its
//! last symbol and not by the next one. Decoding factors `N` by successive
//! small primes using chunked division for speed.

use num_bigint::BigUint;
use num_traits::{One, Zero};
use std::fmt;

/// Maximum exponent allowed for one prime: byte 255 is stored as 255 + 1 = 256.
const MAX_EXPONENT: u32 = 256;
/// Number of prime factors removed per chunked division step.
const CHUNK: u32 = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GodelError {
    /// The number is zero, or has a gap in its prime factors (not canonical).
    NotCanonical,
    /// A prime exponent is larger than 256, so it cannot encode a byte.
    ExponentTooLarge,
    /// The number encodes more symbols than the caller allows.
    TooManySymbols { limit: usize },
}

impl fmt::Display for GodelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GodelError::NotCanonical => {
                write!(
                    f,
                    "not a canonical Gödel number (zero or missing prime factor)"
                )
            }
            GodelError::ExponentTooLarge => {
                write!(f, "prime exponent exceeds the byte range (1..=256)")
            }
            GodelError::TooManySymbols { limit } => {
                write!(f, "encoded message exceeds the limit of {limit} symbols")
            }
        }
    }
}

impl std::error::Error for GodelError {}

/// Incremental generator of primes `2, 3, 5, 7, ...` using trial division.
pub struct PrimeIter {
    candidate: u64,
    primes: Vec<u64>,
}

impl PrimeIter {
    pub fn new() -> Self {
        Self {
            candidate: 2,
            primes: Vec::new(),
        }
    }

    /// Returns the next prime and remembers it for future trial divisions.
    pub fn next_prime(&mut self) -> u64 {
        loop {
            let c = self.candidate;
            self.candidate = self.candidate.saturating_add(1);
            let is_prime = self
                .primes
                .iter()
                .all(|&p| p.saturating_mul(p) > c || !c.is_multiple_of(p));
            if is_prime {
                self.primes.push(c);
                return c;
            }
        }
    }
}

impl Default for PrimeIter {
    fn default() -> Self {
        Self::new()
    }
}

/// Encodes `symbols` as a Gödel number. The empty slice maps to 1.
pub fn encode_symbols(symbols: &[u8]) -> BigUint {
    let mut primes = PrimeIter::new();
    let mut result = BigUint::one();
    for &b in symbols {
        let p = primes.next_prime();
        result *= BigUint::from(p).pow(u32::from(b) + 1);
    }
    result
}

/// Divides `num` by `prime^exponent` using chunks of 16 factors first, then
/// single factors. Returns the exact exponent; `num` is divided in place.
fn extract_exponent(num: &mut BigUint, prime: u32) -> u32 {
    let chunk_pow = BigUint::from(prime).pow(CHUNK);
    let mut exponent = 0u32;

    // Remove p^16 at a time. The guard keeps malformed inputs (e.g. 2^1000000)
    // from looping for a long time once the exponent is already out of range.
    loop {
        if exponent > MAX_EXPONENT {
            break;
        }
        let quotient = &*num / &chunk_pow;
        let remainder = &*num - &quotient * &chunk_pow;
        if remainder.is_zero() {
            *num = quotient;
            exponent += CHUNK;
        } else {
            break;
        }
    }

    // Finish one factor at a time. Stop just above the maximum so the caller
    // can report ExponentTooLarge.
    while exponent <= MAX_EXPONENT && (&*num % prime).is_zero() {
        *num /= prime;
        exponent += 1;
    }
    exponent
}

/// Decodes a Gödel number back into bytes.
///
/// `max_symbols` bounds the output size so malformed or hostile input cannot
/// make the decoder run away.
pub fn decode_symbols(mut num: BigUint, max_symbols: usize) -> Result<Vec<u8>, GodelError> {
    if num.is_zero() {
        return Err(GodelError::NotCanonical);
    }

    let mut primes = PrimeIter::new();
    let mut out = Vec::new();
    while !num.is_one() {
        if out.len() >= max_symbols {
            return Err(GodelError::TooManySymbols { limit: max_symbols });
        }
        let prime = primes.next_prime();
        let prime32 =
            u32::try_from(prime).map_err(|_| GodelError::TooManySymbols { limit: max_symbols })?;
        let exponent = extract_exponent(&mut num, prime32);
        if exponent == 0 {
            // The number is missing a required small prime factor.
            return Err(GodelError::NotCanonical);
        }
        if exponent > MAX_EXPONENT {
            return Err(GodelError::ExponentTooLarge);
        }
        out.push((exponent - 1) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_known_values() {
        assert_eq!(encode_symbols(&[]), BigUint::one());
        assert_eq!(encode_symbols(&[0]), BigUint::from(2u32)); // 2^1
        assert_eq!(encode_symbols(&[1]), BigUint::from(4u32)); // 2^2
        assert_eq!(encode_symbols(&[2, 0]), BigUint::from(24u32)); // 2^3 * 3^1
        assert_eq!(encode_symbols(&[0, 0, 0]), BigUint::from(30u32)); // 2*3*5
    }

    #[test]
    fn primes_are_correct() {
        let mut it = PrimeIter::new();
        let got: Vec<u64> = (0..10).map(|_| it.next_prime()).collect();
        assert_eq!(got, vec![2, 3, 5, 7, 11, 13, 17, 19, 23, 29]);
    }

    #[test]
    fn roundtrip_various_lengths() {
        let mut state = 0x9e3779b97f4a7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xff) as u8
        };
        for len in [0usize, 1, 2, 3, 7, 16, 31, 64, 128] {
            let symbols: Vec<u8> = (0..len).map(|_| next()).collect();
            let num = encode_symbols(&symbols);
            assert_eq!(decode_symbols(num, len.max(1)).unwrap(), symbols);
        }
    }

    #[test]
    fn roundtrip_boundary_bytes() {
        for symbols in [vec![0u8], vec![255u8], vec![0, 255, 0, 255], vec![255; 32]] {
            let num = encode_symbols(&symbols);
            assert_eq!(decode_symbols(num, symbols.len()).unwrap(), symbols);
        }
    }

    #[test]
    fn rejects_zero() {
        assert_eq!(
            decode_symbols(BigUint::zero(), 16),
            Err(GodelError::NotCanonical)
        );
    }

    #[test]
    fn rejects_gap_in_primes() {
        // 3^2 = 9 has no factor 2, so it is not a canonical encoding.
        assert_eq!(
            decode_symbols(BigUint::from(9u32), 16),
            Err(GodelError::NotCanonical)
        );
        // 2 * 5 = 10 has the prime 3 missing.
        assert_eq!(
            decode_symbols(BigUint::from(10u32), 16),
            Err(GodelError::NotCanonical)
        );
    }

    #[test]
    fn rejects_exponent_above_byte_range() {
        // 2^257: exponent 257 cannot encode a byte (max is 256).
        let too_big = BigUint::from(2u32).pow(257);
        assert_eq!(
            decode_symbols(too_big, 16),
            Err(GodelError::ExponentTooLarge)
        );
    }

    #[test]
    fn accepts_max_exponent() {
        // Exponent 256 encodes byte 255.
        let max_ok = BigUint::from(2u32).pow(256);
        assert_eq!(decode_symbols(max_ok, 1).unwrap(), vec![255u8]);
    }

    #[test]
    fn enforces_symbol_limit() {
        let num = encode_symbols(&[1, 2, 3, 4, 5]);
        assert_eq!(
            decode_symbols(num.clone(), 4),
            Err(GodelError::TooManySymbols { limit: 4 })
        );
        assert_eq!(decode_symbols(num, 5).unwrap(), vec![1, 2, 3, 4, 5]);
    }
}
