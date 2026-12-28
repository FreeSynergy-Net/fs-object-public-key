//! `PublicKeyProblem`: why typed text is not a public key.
//!
//! Pattern: Value object – a plain code, compared by value. No `Deserialize`: it is not a stored form.

/// Why typed text is not a public key; the first rule it breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublicKeyProblem {
    /// Nothing typed.
    Empty,
    /// Not exactly four words.
    Fields,
    /// The standard word is not 1 to 32 characters of a-z, 0-9 and `-`, starting with a letter.
    StandardWord,
    /// The algorithm word breaks the same rule.
    AlgorithmWord,
    /// The fingerprint is not 16 to 128 upper-case hex digits in whole bytes.
    FingerprintShape,
    /// The key bytes are not base64.
    NotBase64,
    /// No key bytes.
    NoBytes,
    /// More key bytes than a public key has (over 128 KiB).
    TooManyBytes,
}

impl PublicKeyProblem {
    /// The code word (the name of the variant).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::Fields => "Fields",
            Self::StandardWord => "StandardWord",
            Self::AlgorithmWord => "AlgorithmWord",
            Self::FingerprintShape => "FingerprintShape",
            Self::NotBase64 => "NotBase64",
            Self::NoBytes => "NoBytes",
            Self::TooManyBytes => "TooManyBytes",
        }
    }
}

impl std::fmt::Display for PublicKeyProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.word())
    }
}

impl std::error::Error for PublicKeyProblem {}
