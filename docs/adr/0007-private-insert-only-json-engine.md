# A private JSON engine that only inserts

JAdES needs to read and write JSON, and ADR-0001 rules out a JSON crate. As with PDF and XML (ADR-0003, ADR-0004), we write the least that signing needs: a private module that parses RFC 8259 strictly, keeps the bytes of every value, and only ever inserts our text. Serializing a JWS again would change bytes that are not ours: an existing `etsiU` component, a member rades does not know, whitespace that a reader may have hashed.

## Consequences

- The parser refuses duplicate members, invalid UTF-8, a BOM and bytes around the value, except CR and LF after a compact JWS. Base64url is strict: unpadded, URL alphabet, canonical trailing bits.
- Augmenting, countersigning and co-signing insert: an element before the `]` of `etsiU`, a `header` member, an entry in `signatures`.
- The one rewrite: a compact JWS becomes flattened to gain an unprotected header, and a compact or flattened one becomes general to gain a signature. The new JSON copies every string and every unknown member byte for byte.
- `jades::Jws` opens a JWS once and gives its facts and operations, as `xades::Document` does. A failure of RFC 7515 refuses the JWS. A failure of TS 119 182-1 only is read as a defect of its signature, which is then not co-signed, countersigned or augmented.

## Considered Options

- **Rewriting the outer JSON on every operation**, copying only the signed members. Rejected: it would drop the bytes of unknown members and of clear `etsiU` components, and the second writer would disagree with the first on whitespace.
- **Last-duplicate-wins parsing**, as many JSON libraries do. Rejected: RFC 7515 makes duplicate names fatal, and two readers could see different headers.
