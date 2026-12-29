//! Accept and refuse rows of the public key and its one-line text form.

use fs_core_objects::{Object, ObjectId};
use fs_object_public_key::{PublicKey, PublicKeyKind, PublicKeyProblem};

const FINGERPRINT: &str = "16A4A3EE563AEF51FCF0C55DED7B57C4A1904342";

fn id() -> ObjectId {
    ObjectId::from_bytes([1, 2, 3, 4, 5, 6, 0x70, 8, 0x80, 1, 2, 3, 4, 5, 6, 7])
        .expect("a version 7 id")
}

fn line(standard: &str, algorithm: &str, fingerprint: &str, encoded: &str) -> String {
    format!("{standard} {algorithm} {fingerprint} {encoded}")
}

#[test]
fn a_good_line_is_made_and_comes_back_as_the_same_line() {
    let typed = line("openpgp", "ed25519", FINGERPRINT, "AAECAw==");
    let made = Object::<PublicKeyKind>::make(id(), &typed).expect("a key");
    let value = made.object.value();
    assert_eq!(value.standard(), "openpgp");
    assert_eq!(value.algorithm(), "ed25519");
    assert_eq!(value.fingerprint(), FINGERPRINT);
    assert_eq!(value.bytes(), [0, 1, 2, 3]);
    assert_eq!(value.to_text(), typed);
}

#[test]
fn the_refusals_are_the_first_rule_broken() {
    let parse = PublicKey::parse;
    assert_eq!(parse("  ").unwrap_err(), PublicKeyProblem::Empty);
    assert_eq!(
        parse("openpgp ed25519 AB").unwrap_err(),
        PublicKeyProblem::Fields
    );
    assert_eq!(
        parse(&line("OpenPGP", "ed25519", FINGERPRINT, "AAEC")).unwrap_err(),
        PublicKeyProblem::StandardWord
    );
    assert_eq!(
        parse(&line("openpgp", "1ed", FINGERPRINT, "AAEC")).unwrap_err(),
        PublicKeyProblem::AlgorithmWord
    );
    assert_eq!(
        parse(&line("openpgp", "ed25519", "abcdef0123456789", "AAEC")).unwrap_err(),
        PublicKeyProblem::FingerprintShape,
        "lower case"
    );
    assert_eq!(
        parse(&line("openpgp", "ed25519", "ABCDEF0123456", "AAEC")).unwrap_err(),
        PublicKeyProblem::FingerprintShape,
        "short and odd"
    );
    assert_eq!(
        parse(&line("openpgp", "ed25519", FINGERPRINT, "!!!!")).unwrap_err(),
        PublicKeyProblem::NotBase64
    );
    assert_eq!(
        PublicKey::new("openpgp", "ed25519", FINGERPRINT, Vec::new()).unwrap_err(),
        PublicKeyProblem::NoBytes
    );
}

#[test]
fn more_bytes_than_a_key_has_are_refused_before_and_after_decoding() {
    let big = "A".repeat(200_000);
    assert_eq!(
        PublicKey::parse(&line("openpgp", "ed25519", FINGERPRINT, &big)).unwrap_err(),
        PublicKeyProblem::TooManyBytes,
        "refused on the text length, before any decoding"
    );
    assert_eq!(
        PublicKey::new("openpgp", "ed25519", FINGERPRINT, vec![1; 128 * 1024 + 1]).unwrap_err(),
        PublicKeyProblem::TooManyBytes
    );
    assert!(PublicKey::new("openpgp", "ed25519", FINGERPRINT, vec![1; 128 * 1024]).is_ok());
}

#[test]
fn identity_is_the_standard_the_fingerprint_and_the_bytes() {
    let a = PublicKey::new("openpgp", "ed25519", FINGERPRINT, vec![1, 2]).expect("a");
    let b = PublicKey::new("openpgp", "eddsa", FINGERPRINT, vec![1, 2]).expect("b");
    let other_standard = PublicKey::new("minisign", "ed25519", FINGERPRINT, vec![1, 2]).expect("c");
    let other_bytes = PublicKey::new("openpgp", "ed25519", FINGERPRINT, vec![9, 9, 9]).expect("d");
    assert_eq!(a, b, "the same key spelled another way is one key");
    assert_ne!(a, other_standard);
    assert_ne!(
        a, other_bytes,
        "the same fingerprint over other bytes is another key, never the trusted one"
    );
}
