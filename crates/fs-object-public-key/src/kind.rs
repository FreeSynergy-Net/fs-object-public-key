//! `PublicKeyKind`: the kind of object "public key".
//!
//! Pattern: Template method with a sealed call – the kind brings its check, only the contract (`Object::make`) calls it.

use fs_core_objects::{AiCeiling, CheckToken, Declared, Kind, Marking, Sight};

use crate::{PublicKey, PublicKeyProblem};

/// The kind of object "public key". Make one with `Object::<PublicKeyKind>::make(id, "openpgp ed25519 16A4... <base64>")`.
#[derive(Clone, Copy, Debug)]
pub struct PublicKeyKind;

impl Declared for PublicKeyKind {
    const NAME: &'static str = "public-key";
    const VERSION: u32 = 1;
    const MARKING: Marking = Marking::Open;
    const SIGHT: Sight = Sight::Owner;
    const AI_CEILING: AiCeiling = AiCeiling::Read;
    const MAX_RAW_BYTES: usize = 192 * 1024;
}

impl Kind for PublicKeyKind {
    type Value = PublicKey;
    type Problem = PublicKeyProblem;

    fn check(_token: &CheckToken, raw: &str) -> Result<PublicKey, PublicKeyProblem> {
        PublicKey::parse(raw)
    }

    fn text(value: &PublicKey) -> String {
        value.to_text()
    }
}
