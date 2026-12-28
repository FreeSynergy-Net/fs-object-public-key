//! `PublicKey`: a standard word, an algorithm word, a fingerprint and the key bytes as received.
//!
//! Pattern: Value object – valid on construction; two values are equal when the standard word, the fingerprint AND the key bytes are
//! equal: the fingerprint is given by the caller and not derived here, so it alone never makes two keys one (a key with other bytes
//! under a trusted fingerprint is another key). The same key armored twice, or re-sent with another algorithm spelling, is one key.

use std::hash::{Hash, Hasher};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::PublicKeyProblem;

/// The most bytes of a key (decoded): a public key with many user ids and subkeys is far below this.
pub const MAX_KEY_BYTES: usize = 128 * 1024;

/// A public key of some standard.
#[derive(Clone, Debug)]
pub struct PublicKey {
    standard: String,
    algorithm: String,
    fingerprint: String,
    bytes: Vec<u8>,
}

/// A word of a standard or an algorithm: `[a-z][a-z0-9-]{0,31}`.
fn word_ok(word: &str) -> bool {
    let mut chars = word.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && word.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// 16 to 128 upper-case hex digits, an even number of them.
fn fingerprint_ok(text: &str) -> bool {
    (16..=128).contains(&text.len())
        && text.len().is_multiple_of(2)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

impl PublicKey {
    /// Make a key from its parts, checking every one.
    ///
    /// # Errors
    /// `StandardWord`, `AlgorithmWord`, `FingerprintShape`, `NoBytes`, `TooManyBytes`.
    pub fn new(
        standard: &str,
        algorithm: &str,
        fingerprint: &str,
        bytes: Vec<u8>,
    ) -> Result<Self, PublicKeyProblem> {
        if !word_ok(standard) {
            return Err(PublicKeyProblem::StandardWord);
        }
        if !word_ok(algorithm) {
            return Err(PublicKeyProblem::AlgorithmWord);
        }
        if !fingerprint_ok(fingerprint) {
            return Err(PublicKeyProblem::FingerprintShape);
        }
        if bytes.is_empty() {
            return Err(PublicKeyProblem::NoBytes);
        }
        if bytes.len() > MAX_KEY_BYTES {
            return Err(PublicKeyProblem::TooManyBytes);
        }
        Ok(Self {
            standard: standard.to_owned(),
            algorithm: algorithm.to_owned(),
            fingerprint: fingerprint.to_owned(),
            bytes,
        })
    }

    /// From the one-line text form `<standard> <algorithm> <FINGERPRINT> <base64 bytes>`.
    ///
    /// # Errors
    /// `Empty`, `Fields`, `NotBase64`, and the errors of [`PublicKey::new`].
    pub fn parse(typed: &str) -> Result<Self, PublicKeyProblem> {
        let typed = typed.trim();
        if typed.is_empty() {
            return Err(PublicKeyProblem::Empty);
        }
        let parts: Vec<&str> = typed.split_whitespace().collect();
        let [standard, algorithm, fingerprint, encoded] = parts[..] else {
            return Err(PublicKeyProblem::Fields);
        };
        // refuse before decoding: the decoded length is at most three quarters of the text
        if encoded.len() > MAX_KEY_BYTES / 3 * 4 + 4 {
            return Err(PublicKeyProblem::TooManyBytes);
        }
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| PublicKeyProblem::NotBase64)?;
        Self::new(standard, algorithm, fingerprint, bytes)
    }

    /// The standard word.
    #[must_use]
    pub fn standard(&self) -> &str {
        &self.standard
    }

    /// The algorithm word.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// The fingerprint, upper-case hex.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The key bytes as received.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The canonical one-line text.
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "{} {} {} {}",
            self.standard,
            self.algorithm,
            self.fingerprint,
            STANDARD.encode(&self.bytes)
        )
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.standard == other.standard
            && self.fingerprint == other.fingerprint
            && self.bytes == other.bytes
    }
}

impl Eq for PublicKey {}

impl Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.standard.hash(state);
        self.fingerprint.hash(state);
        self.bytes.hash(state);
    }
}
