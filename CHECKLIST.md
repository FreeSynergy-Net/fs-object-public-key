# Checklist

0. Landing head is half finished: it needs `fs-core-objects` 0.11.0 in the index (not listed yet), then the Cargo.lock made from the index (tracked, A3 rule: no library tag without a tracked lock), the version check, rows A3 + A4/A2, the TAG rows and the additions head. Delete this line when it lands.
1. The signature object (`fs-object-signature`) is the sibling kind; its text form is `<standard> <hash|-> <issuer|-> <created|-> <base64>`.
2. The corpus: real keys of more standards when their format packages exist.
3. A constructor from the facts a format package read (fingerprint derived there), so the object is never made from a claimed fingerprint by hand.
