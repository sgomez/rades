# Own formats from the ETSI standards, easiest first, with DSS as the oracle

rFirma signs through a GraalVM build of AutoFirma's Java code, which ties it to the platforms GraalVM ships for. rades replaces it with pure Rust, written from the ETSI standards rather than ported: AutoFirma is mostly glue over BouncyCastle, a patched iText and Apache Santuario, so a port would mean porting those too. We write every format layer ourselves and take only the primitives (hashes, RSA/ECDSA, DER, X.509) from RustCrypto.

## Considered Options

Building on the existing Rust AdES crates (`underskrift`, `bergshamra`, `tsp-ltv`) would have been faster. They are rejected because they are 0.x with a single maintainer, and they lack what rFirma needs: signature policies (EPES), custom signed attributes and generic CAdES outside PDF.

## Consequences

- Formats land from easiest to hardest, so the hard pieces (PDF parsing, C14N, revocation) come after the easy ones have shaped the API: CAdES B-B, JAdES, ASiC-S, the RFC 3161 client for B-T, PAdES, XAdES, then B-LT, B-LTA and validation.
- PAdES moves ahead of JAdES and ASiC-S (2026-12-13): it reuses the finished CAdES and needs nothing from either. The cost is that the API meets its second format later, and that JAdES, which public bodies must accept from 2027-02-23, starts later.
- XAdES, with its XML engine, also moves ahead of JAdES and ASiC-S (2026-12-16): rFirma signs XAdES and FacturaE through its Java bridge, and no JAdES. The cost is that JAdES starts later still.
- Validation with a verdict (chain, revocation, constraints) moves ahead of B-LT and B-LTA (2026-12-30): both levels carry the material it checks, and CIR 2026/248 asks public bodies to accept signatures, not to create them. The cost is that B-LT starts later.
- DSS validates every format in the CI. It is Java, but only in the tests, never in the crate.
- DSS proves that what we generate is valid, not that a format is complete. Completeness is a matrix of the ETSI baseline requirements (EN 319 122, 132, 142, 162; TS 119 182-1) and their test specifications, each row pointing at its test.
- Deflate counts as a primitive (2026-12-13): reading a PDF needs it, it is a generic algorithm like a hash, and RustCrypto has none. It comes from `miniz_oxide`, only to decompress; the PNG predictors are part of PDF and are ours.
- Deflate also compresses (2026-12-18): a container stores its data objects deflated, as AutoFirma's and DSS's do. The same `miniz_oxide` does it; CRC-32 is ours.
- Symmetric ciphers are primitives too (2026-12-13): signing an encrypted PDF needs AES and, to open most of them, RC4 and MD5. They come from RustCrypto, and RC4 and MD5 stay in one private module that serves nothing else.
- A primitive used only by the tests may come from outside RustCrypto (2026-12-19): RustCrypto has no Ed25519 signer, so JAdES's tests sign with `ed25519-dalek` as a dev-dependency. The crate itself never signs.
- `ed25519-dalek` also verifies Ed25519 in the crate, and never signs there (2026-12-22): RustCrypto has no Ed25519 either way.
- A third-party crate in the format layers needs a new ADR that supersedes this one.
