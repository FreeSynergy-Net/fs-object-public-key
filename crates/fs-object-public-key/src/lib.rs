//! Pattern: Value kind of the object contract – the public key as a kind of object (`PublicKeyKind`), with its value type
//! [`PublicKey`] and its refusal [`PublicKeyProblem`].
//!
//! The object is STANDARD-NEUTRAL: a standard word (`openpgp`, later `minisign`, `ssh`, ...), the key bytes as received (decoded from
//! whatever armor the standard uses; the armor is the format's business), the algorithm word and the fingerprint. The kind checks
//! only bounds, the shape of the two words and of the fingerprint and that the bytes are there. It does NOT parse the key (that is
//! the format package of the standard) and it does NOT judge it (bindings, expiry, revocation are the verdict of the operator; no
//! "revoked" is stored here). Identity of a value is the standard word, the fingerprint and the key bytes (the fingerprint is given, never derived here, so it
//! alone is no identity).
//!
//! The fingerprint is the CALLER'S CLAIM: this kind never derives it from the bytes; only the format package of the standard
//! (`fs-format-openpgp` for `openpgp`) derives or checks it, and the object is made from what that package read.
//!
//! The text form is one line of four words: `<standard> <algorithm> <FINGERPRINT> <base64 bytes>`.
//!
//! Declaration: a public key is published on purpose, so the marking is open, the sight is the owner's (the person shares it by
//! choice) and an AI seat may read it. The golden row in `tests/declaration.rs` pins it.
//!
//! The crate depends on `fs-object` only (and `base64`): no format crate, no other kernel crate.

mod kind;
mod problem;
mod value;

pub use kind::PublicKeyKind;
pub use problem::PublicKeyProblem;
pub use value::PublicKey;
