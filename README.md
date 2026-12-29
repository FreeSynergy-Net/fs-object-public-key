# fs-object-public-key

The public key as a value kind of the FreeSynergy object contract (`fs-core-objects`). The object is standard-neutral: a standard word (`openpgp`, later `minisign`, `ssh`, ...), the algorithm word, the fingerprint and the key bytes as received.

- Text form, one line: `<standard> <algorithm> <FINGERPRINT> <base64 bytes>`.
- The kind checks only bounds (key bytes at most 128 KiB, refused on the text length before decoding), the shape of the two words and of the fingerprint, and that the bytes are there.
- It does not parse the key (that is the format package of the standard) and does not judge it: no "revoked", no "trusted" is stored here.
- Identity of a value: standard word, fingerprint and key bytes (the fingerprint is given by the caller, never derived here, so it alone is no identity).
- Declared: marking open, sight owner, AI ceiling read. The golden row in `tests/declaration.rs` pins it.

Depends on `fs-core-objects` only (and `base64`). Written with AI help (Claude Sonnet 5.5).

Licence: MIT OR Apache-2.0.
