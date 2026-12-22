# A private XML engine that only inserts

XAdES needs to read and write XML, and ADR-0001 rules out an XML crate. As with PDF (ADR-0003), we write the least that signing needs: a private module that reads a whole file from memory, refuses what conforming readers could see differently, and only ever inserts our elements. Serializing a document again would change bytes that are not ours and can break the signatures it already has.

## Consequences

- `xades::Document` opens an XML once and gives its facts and operations: sign, co-sign, countersign, augment. Free functions cover what starts without one: enveloping any content, and detached. The nodes underneath are not public: rades is not an XML library.
- The one change to foreign bytes: an empty root `<r/>` becomes `<r></r>` to receive a signature.
- The caller names the element to sign, and the element the signature goes in, by the value of an identifier (`xml:id` or an attribute whose local name is `id`), refused if missing or repeated. By default the signature is the last child of the root. An element with no identifier cannot be named, since adding one would change foreign bytes.
- `Id` values are derived by a digest from the signing inputs, and derived again if the value is already in the document. Signing takes no randomness, so the same inputs give the same signature.
- Co-signing an enveloping signature wraps both in a new root the caller names. It may not declare a default namespace, which the first signature's unprefixed content would inherit. The co-signature references the first signature's `ds:Object` with no `Type`: DSS takes `Type="…#Object"` outside its own signature for signature wrapping and refuses it.

## Considered Options

- **An XPath 1.0 engine to verify any reference.** Rejected: it also needs canonicalization of arbitrary node sets and limits against hostile expressions, and only 2 of the 212 signatures in DSS's XAdES files need it. rades recognizes the known spellings of "leave out the signatures", and validation reports any other expression as unsupported.
- **Free functions over bytes, as in CAdES.** Rejected: each call would parse and check the XML again.
- **Naming nodes by XPath.** Rejected: it needs an XPath engine.
- **An injected `rng` for `Id` values**, which ADR-0002 allows. Rejected: an `Id` needs no secrecy, and a digest keeps the output reproducible without a seed.
- **Refusing to co-sign an enveloping signature.** Rejected: it is AutoFirma's default packaging, so those co-signatures would stay on rFirma's Java bridge.
