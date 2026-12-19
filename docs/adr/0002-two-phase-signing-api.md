# Two-phase signing: data to sign out, signature values in

The signing key never enters the crate, so every format signs in two phases. Phase 1 takes the content, the signer certificate, an explicit signature algorithm, the signing time and typed options, and returns a `PendingSignature` holding a list of data to sign. Phase 2 consumes it with one signature value per item and returns a B-B signature. Higher levels are augmentation of a finished signature, not more phases.

- **Data to sign is the DTBS, not its digest.** EdDSA and pure ML-DSA sign the message, not a hash. It carries the signature algorithm and offers digest and `DigestInfo` views for keys that sign hashes.
- **The caller names the signature algorithm in phase 1**, because it ends up in signed content (XAdES `SignatureMethod`, JAdES `alg`, CAdES `cms-algorithm-protection`). rades rejects one that does not fit the certificate's key or is forbidden, and has no default.
- **Time is a value, randomness a `&mut impl CryptoRng`** on each call that needs it. The library has no clock and no OS randomness, so a signature is reproducible (B-36).
- **`PendingSignature` lives in memory and is not serializable.** `complete` consumes it, so a signature value cannot be applied twice.
- **One operation can need several signature values**, e.g. countersigning several signatures. They match the data to sign by position, and the count is checked.
- **Options are typed per format**, built from shared value types named after the ETSI attributes (policy, commitment type, signer location, signer role). Co-signing and countersigning are operations on an existing signature. A countersignature takes explicit targets from the signer tree the existing signature exposes.
- **A commitment type carries an OID, a URI or both** (2026-12-16): CAdES and PAdES write the OID, XAdES only the URI (EN 319 132-1, §5.2.3). The named types of TS 119 172-1 have both, and a format refuses a type it cannot express.
- **Augmentation is sans-IO.** rades builds the time-stamp request and checks the response; the caller moves the bytes.
- **In PAdES a content time stamp is added to the pending signature**, not passed as an option (2026-12-13): it covers the bytes around the reserved space, which exist only once phase 1 has laid out the revision. It changes the data to sign, so it goes before signing.
- **Formats share phase 2, not phase 1** (2026-12-19): the trait `Pending` gives `data_to_sign` and `complete` of every format's `PendingSignature`, so one function can drive the key for any of them. CAdES and JAdES showed that the content, the options and augmentation differ in each format, so phase 1 stays a function of each.
- **A scheme without a digest has none** (2026-12-19): `SignatureAlgorithm::digest_algorithm` is an `Option`, empty for Ed25519, and the digest views of its data to sign fail.

## Considered Options

- **A digest as the data to sign.** Rejected: it locks out EdDSA and pure ML-DSA.
- **AutoFirma's string `extraParams`.** Rejected: untyped, and it would carry AutoFirma's key names into a format library.
- **A serializable state token, like AutoFirma's `TriphaseData`**, to finish in another process. Rejected until someone needs it. A stateless phase 2 that recomputes phase 1 from the same inputs stays possible without changing this API, since the output is reproducible.
- **AutoFirma's countersignature targets** (`tree`, `leafs`, `nodes`, `signers`). Rejected: they are selection policies, not ETSI concepts, and are a few lines over the signer tree.
- **A time-stamp call between the phases, or a TSP client that does network I/O.** Rejected: the time stamp covers the signature value, so it comes after phase 2. A network client would also pick an HTTP stack and an async runtime for every user.
