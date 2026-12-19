# Crates to verify every algorithm rades reads

Answers [#454](https://github.com/sgomez/rades/issues/454): which crates verify each signature algorithm rades reads, and at what cost. Researched 2026-12-19 from crates.io metadata, the RustCrypto and dalek repositories, the RustSec advisory database and a scratch crate built outside the repo. Reference-style links are at the end.

## What rades reads today

`src/algorithm.rs` reads RSA PKCS#1 v1.5, RSASSA-PSS (with MGF1 parameters), ECDSA and Ed25519, with SHA-2 and SHA3 digests. `src/certificate.rs` recognises `rsaEncryption`, `id-ecPublicKey` on P-256, P-384 and P-521 (any other curve is `UnsupportedCurve`) and `id-Ed25519`. The ticket adds the curves and digests found in the wild: brainpoolP256r1, P384r1 and P512r1 (OIDs `1.3.36.3.3.2.8.1.1.7`, `.11`, `.13`), FRP256v1 (`1.2.250.1.223.101.256.1`), SHA-1 and SHA-224.

## Per algorithm

| Algorithm | Crate | Version and MSRV | Maturity | Licence | Key from the SPKI |
| --- | --- | --- | --- | --- | --- |
| RSA PKCS#1 v1.5, PSS | `rsa` | 0.10.0, 1.87 | One old audit, of a codebase that has "diverged significantly" since; 0.10 moves to `crypto-bigint` and fixes the Marvin timing leak ([RUSTSEC-2023-0071] patched `>= 0.10.0`). PKCS#1 v1.5 sits behind the `pkcs1v15` feature. [rsa-readme] | MIT OR Apache-2.0 | `RsaPublicKey::from_public_key_der` (spki 0.8) |
| ECDSA (generic) | `ecdsa` | 0.17.1, 1.87 | "Never been independently audited". 0.17.0 is yanked ([RUSTSEC-2026-0675], P-521 prehash signing; withdrawn in favour of the p521 advisory). [ecdsa-readme] | Apache-2.0 OR MIT | `VerifyingKey::<C>::from_public_key_der` |
| P-256, P-384 | `p256`, `p384` | 0.14.0, 1.85 (pulls `elliptic-curve` and `crypto-bigint`, see MSRV) | Complete RCB formulas from `primeorder`, unaudited. p256 carries a December 2026 notice against choosing P-256 for new applications; it says nothing against verifying existing signatures. [p256-readme], [primeorder-readme] | Apache-2.0 OR MIT | through `ecdsa` |
| P-521 | `p521` | 0.14.1, 1.87 | As above; 0.14.0 is yanked ([RUSTSEC-2026-0662], a signing bug). | Apache-2.0 OR MIT | through `ecdsa` |
| brainpoolP256r1, P384r1 | `bp256`, `bp384` | 0.14.0, 1.85 | Same `primeorder` arithmetic behind the `arithmetic` feature; the README gives no security notes at all. Ticked in the RustCrypto curve tracker. [ec-readme], [other-curves] | Apache-2.0 OR MIT | through `ecdsa` |
| brainpoolP512r1 | none in RustCrypto | – | Unticked in [other-curves]; a draft `bp512` PR was closed ([ec-1186]). Third-party `bp512-nestler` and `confium-bp512` exist, each a few hundred downloads from one author. | – | – |
| FRP256v1 | none | – | No crate on crates.io names it. | – | – |
| Ed25519 | `ed25519-dalek` (dalek-cryptography, not RustCrypto) | 3.0.0, 1.85 (`curve25519-dalek` 5.1.0) | `#![forbid(unsafe_code)]` in the crate, `verify_strict` against weak-key forgery. RustCrypto ships only the `ed25519` types crate. [RUSTSEC-2026-0620] hits only the AVX-512 backend of `curve25519-dalek` ≤ 5.0.0, never on by default; 5.1.0 is patched. [ed-readme] | BSD-3-Clause | `VerifyingKey::from_public_key_der` (`pkcs8` feature) |
| SHA-1 | `sha1` | 0.11.0, 1.85 | "Practically vulnerable to chosen-prefix collisions … for legacy interoperability only". `sha1-checked` detects collision attempts but its 0.11 line is still a release candidate. [sha1-readme] | MIT OR Apache-2.0 | – |
| SHA-224 | `sha2` (already a dependency) | 0.11.0 at 1.85; 0.11.1+ needs 1.88 | Already in use. | MIT OR Apache-2.0 | – |

Constant time matters little here: verification handles only public data. Ed25519 and RSA verification run on public keys; the side-channel advisories above concern private-key operations.

## Checked in a scratch crate

A throwaway crate (edition 2024, never in the repo) with `rsa` 0.10, `ecdsa` 0.17.1, `p256`, `p384`, `p521`, `bp256`, `bp384`, `ed25519-dalek` 3, `sha1` 0.11 and `sha2` 0.11 verified OpenSSL 4.1.1 signatures over generated keys, each key taken from an `x509-cert` 0.3 certificate as `subject_public_key_info().to_der()` and then `from_public_key_der`:

- ECDSA on P-256, P-384, P-521, brainpoolP256r1 and P384r1 with SHA-1, SHA-224 and SHA-256 (plus SHA-384 and SHA-512 on P-521) through `PrehashVerifier::verify_prehash` on the DER signature: all pass, so a digest shorter than the curve order is fine. Tampered digests fail.
- RSA 1024, 2048, 4096 and 8192 bits, PKCS#1 v1.5 and PSS with SHA-1, SHA-224 and SHA-256: all pass. `rsa` accepts moduli of 1024 to 8192 bits by default (`PublicKey::MIN_SIZE`, `MAX_SIZE`); anything outside needs `new_with_size_limits` from the decoded components.
- PSS: `Pss::<D>::new()` expects a salt as long as the digest; a 20-byte salt fails unless rades passes it (`new_with_salt(20)`) or leaves `salt_len: None` to detect it. MGF1 always uses the message digest, so a PSS signature with a different MGF1 hash fails.
- A PKCS#1 v1.5 signature whose `DigestInfo` omits the NULL parameters fails `Pkcs1v15Sign::new::<Sha256>()`.
- Ed25519 `verify_strict` passes; a changed message fails.
- `x509-cert` 0.3 parses a brainpoolP512r1 SPKI, so rades can read the key and name the curve even without arithmetic for it.
- `cargo deny check licenses advisories bans` with the repo's `deny.toml` passes. The `RUSTSEC-2023-0071` ignore goes unused once `rsa` is 0.10.
- The whole set resolves to one version of `spki` (0.8), `der` (0.8), `sha2` (0.11) and `signature` (3). Against rades's current normal dependencies it adds 30 crates, among them `crypto-bigint`, `crypto-primes`, `elliptic-curve`, `primeorder`, `primefield`, `ff`, `group`, `rfc6979`, `hmac`, `pkcs1`, `pkcs8`, `sec1`, `subtle` and `curve25519-dalek`. A clean release build of the scratch crate took 6.4 s on an Apple Silicon laptop.

## MSRV

At `rust-version = "1.85"` no non-yanked set exists: every `crypto-bigint` 0.7 release up to 0.7.8 is yanked (0.7.0–0.7.5 by [RUSTSEC-2026-0387], a constant-time fix, the rest for a breaking change), and 0.7.9+ needs 1.87; so do `ecdsa` 0.17.1, `p521` 0.14.1 and `rsa` 0.10. With `yanked = "deny"` in `deny.toml`, verification needs **`rust-version = "1.87"`**. The resolver then keeps `sha2` at 0.11.0; 1.88 would admit `sha2` 0.11.3. rFirma already declares 1.88, so the bump costs the first consumer nothing. `README.md` states the MSRV and would change with it.

## Curves with no usable crate

brainpoolP512r1 and FRP256v1 have no RustCrypto implementation, and ADR-0001 rules out both writing curve arithmetic in rades and taking a primitive from a single-maintainer crate without a new ADR. rades reads such a signature as usual, names the curve from its OID, and reports a typed "unsupported algorithm" finding instead of a verification result, the same treatment the map proposes for MD5 and MD2. Reading never fails on it. If RustCrypto ships `bp512`, it joins the set in a patch.

## Recommendation

Normal dependencies, with `rust-version` raised to 1.87:

```toml
rsa = { version = "0.10", default-features = false, features = ["encoding", "pkcs1v15"] }
ecdsa = { version = "0.17.1", default-features = false, features = ["der", "digest", "pkcs8"] }
p256 = { version = "0.14", default-features = false, features = ["ecdsa", "pkcs8"] }
p384 = { version = "0.14", default-features = false, features = ["ecdsa", "pkcs8"] }
p521 = { version = "0.14.1", default-features = false, features = ["ecdsa", "pkcs8"] }
bp256 = { version = "0.14", default-features = false, features = ["arithmetic", "pkcs8"] }
bp384 = { version = "0.14", default-features = false, features = ["arithmetic", "pkcs8"] }
ed25519-dalek = { version = "3", default-features = false, features = ["pkcs8"] }
sha1 = { version = "0.11", default-features = false, features = ["oid"] }
```

`sha2` already covers SHA-224, with the `oid` feature `Pkcs1v15Sign::new::<D>` needs on by default; `sha1` needs it named. The dev-dependency `rsa` 0.9 moves to 0.10, which drops the `RUSTSEC-2023-0071` ignore. Keys enter as SPKI DER through `DecodePublicKey::from_public_key_der`, one entry point for every algorithm.

Two consequences need writing down:

- **ADR-0001** allows `ed25519-dalek` only in the tests. Verifying Ed25519 in the crate needs a new consequence line in ADR-0001: no RustCrypto crate verifies Ed25519.
- **PSS parameters**: rades passes the salt length it reads to `Pss::new_with_salt` and reports a PSS signature whose MGF1 hash differs from the message hash as unsupported.

### Rejected

- **`rsa` 0.9**: builds at 1.65, but carries the Marvin advisory, uses `spki` 0.7 and `sha2` 0.10 (a second copy of each next to rades's 0.8 and 0.11), and is superseded.
- **Staying at 1.85**: possible only with yanked `crypto-bigint`, `ecdsa` and `p521` releases that `deny.toml` refuses and that carry the advisories above.
- **`bp512-nestler`, `confium-bp512`**: single-author, young, low-use crates outside RustCrypto; ADR-0001 asks for RustCrypto primitives.
- **Writing brainpoolP512r1 or FRP256v1 arithmetic in rades** (on `primeorder` and `crypto-bigint`): a primitive, which ADR-0001 keeps out. The last build blocker for a 512-bit-scalar curve on that stack, `hybrid-array`'s missing `U513`, is gone since `hybrid-array` 0.4.15 ([ec-1921]), so a RustCrypto `bp512` is plausible.
- **`ring`, `aws-lc-rs`, `openssl`**: C or assembly, not the same on every platform Rust targets, and outside RustCrypto.
- **`sha1-checked` for SHA-1**: its compatible release is a release candidate; the "weak algorithm" finding already flags SHA-1.

## Open

- **Ed25519 strictness**: `verify_strict` rejects small-order keys and non-canonical encodings that `verify` accepts. Which one matches DSS's verdicts is for the oracle to show.
- **`DigestInfo` without NULL**: some old PKCS#1 v1.5 signatures omit the NULL. Accepting them takes a second check through `Pkcs1v15Sign::new_unprefixed` on the alternative encoding; whether to accept them is for DSS's verdicts and the "foreign, malformed signatures" item of #451.
- **RSA below 1024 bits**: `rsa` refuses them by default. Verifying them with a weak-key finding or reporting them as unsupported is a policy choice for the roadmap ticket.

[RUSTSEC-2023-0071]: https://rustsec.org/advisories/RUSTSEC-2023-0071.html
[RUSTSEC-2026-0387]: https://github.com/rustsec/advisory-db/blob/main/crates/crypto-bigint/RUSTSEC-2026-0387.md
[RUSTSEC-2026-0620]: https://github.com/rustsec/advisory-db/blob/main/crates/curve25519-dalek/RUSTSEC-2026-0620.md
[RUSTSEC-2026-0662]: https://github.com/rustsec/advisory-db/blob/main/crates/p521/RUSTSEC-2026-0662.md
[RUSTSEC-2026-0675]: https://github.com/rustsec/advisory-db/blob/main/crates/ecdsa/RUSTSEC-2026-0675.md
[rsa-readme]: https://github.com/RustCrypto/RSA/blob/master/README.md
[ecdsa-readme]: https://github.com/RustCrypto/signatures/blob/master/ecdsa/README.md
[p256-readme]: https://github.com/RustCrypto/elliptic-curves/blob/master/p256/README.md
[primeorder-readme]: https://github.com/RustCrypto/elliptic-curves/blob/master/primeorder/README.md
[ec-readme]: https://github.com/RustCrypto/elliptic-curves/blob/master/README.md
[other-curves]: https://github.com/RustCrypto/elliptic-curves/issues/114
[ec-1186]: https://github.com/RustCrypto/elliptic-curves/pull/1186
[ec-1921]: https://github.com/RustCrypto/elliptic-curves/issues/1921
[ed-readme]: https://github.com/dalek-cryptography/curve25519-dalek/blob/main/ed25519-dalek/README.md
[sha1-readme]: https://github.com/RustCrypto/hashes/blob/master/sha1/README.md
