//! The golden declaration row of the kind: a weakening (a lower marking, a wider sight, a higher ceiling) turns this red and forces the
//! `VERSION` step of the kind in the same head.

use fs_core_objects::{AiCeiling, Declaration, Declared, Marking, Sight, declaration_of};
use fs_object_public_key::PublicKeyKind;

#[test]
fn the_golden_declaration_row_of_the_public_key_kind() {
    assert_eq!(
        declaration_of::<PublicKeyKind>(),
        Declaration::new(Marking::Open, Sight::Owner, AiCeiling::Read)
    );
    assert_eq!(PublicKeyKind::VERSION, 1);
    assert_eq!(PublicKeyKind::NAME, "public-key");
}
