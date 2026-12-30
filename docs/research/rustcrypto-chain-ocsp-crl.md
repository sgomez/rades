# RustCrypto for chains, OCSP and CRL

What the RustCrypto crates give for path building, path validation, OCSP and CRL, and what rades has to write. Researched 2026-12-30 for [#582](https://github.com/sgomez/rades/issues/582), from the published crates, their source at [`da62ba0`][src], the RFCs and EN 319 102-1 V1.4.1.

Each claim is **read** (in the source or standard linked), **run** (a throwaway project with rades's dependencies and `Cargo.lock`, on Rust 1.87) or **inferred**, which is marked. Links are at the end.

## Answer

RustCrypto gives **types, not logic**. No RustCrypto crate builds a path, runs any step of RFC 5280 §6 or judges an OCSP response or a CRL. The nearest is `SingleResponse::from_crl` in `x509-ocsp`, a responder's helper that looks a serial number up in a CRL without checking who issued it. `x509-cert`, already a dependency, covers certificates and nearly every extension needed. The only OCSP crate that shares its types, `x509-ocsp`, is a release candidate and only holds structures.

## Crates

| Crate | Latest | MSRV | With rades's `der` 0.8.3 and `x509-cert` 0.3.2 | Gives |
| --- | --- | --- | --- | --- |
| [`x509-cert`][c-cert] | 0.3.2 (2026-12-16) | 1.87 | In use | Certificates, `CertificateList`, extension types |
| [`x509-ocsp`][c-ocsp] | **0.3.0-rc.1** (2026-11-09) | 1.87 | Resolves and compiles; adds one package | RFC 6960 structures; request and response builders behind a feature |
| `x509-ocsp`, last stable | 0.2.1 (2024-01-08) | 1.65 | Compiles, but adds a second `der` (0.7), `spki`, `const-oid` and `x509-cert` (0.2.5), whose types are not rades's | The same |

All run. `x509-ocsp = "0.3"` does not resolve: Cargo needs the pre-release named.

RustCrypto's own request for certificate verification, [formats#838][i838], has been open since 2023. A maintainer answers there that it is not implemented and points to the third-party `certval`.

### What `x509-cert` covers

- **Has a type (read):** basic constraints, key usage, extended key usage, name constraints, policy constraints, policy mappings, certificate policies, CRL distribution points, freshest CRL, authority information access, key identifiers, alternative names, CRL number, delta CRL indicator, issuing distribution point (IDP), CRL reason.
- **Has only an OID (read):** `inhibitAnyPolicy`, `noRevAvail`, `id-pkix-ocsp-nocheck`, `certificateIssuer` of a CRL entry. The values are trivial (`INTEGER`, `NULL`, `GeneralNames`).
- **Name comparison is binary (run).** The same common name as `PrintableString` and as `UTF8String` compares unequal. RFC 5280 §7.1 requires case folding and space handling between the two.
- **Unknown critical extensions decode silently (run).** The crate keeps the `critical` flag and rejects nothing, so refusing them is ours. Repeated extensions also decode; only `get_extension` for that type fails.

### Defects that matter here

- **IDP before 0.3.2 had the wrong OID** ([#2389][i2389], fixed by [#2577][p2577]). A lookup by type found no IDP, so an indirect or partial CRL read as a complete one. rades's `Cargo.toml` asks for `0.3`, which lets a consumer resolve 0.3.0.
- **A v1 CRL does not decode** ([#2544][i2544], open; run). RFC 5280 §5 requires applications that support CRLs to process v1 complete CRLs.
- `UserNotice` does not decode with a `noticeRef` (run). It does not matter while policy qualifiers stay raw.

## Encodings in the wild

Everything goes through strict DER. Run on synthetic input:

| Input | Result |
| --- | --- |
| Indefinite length | Error |
| `GeneralizedTime` with fractions of a second | Error |
| `BOOLEAN` true as `01` | Error |
| Serial number of 22 octets (21 passes) | Error |
| Negative serial number, empty `revokedCertificates` | Accepted |
| Explicit `critical FALSE` | Accepted, dropped on re-encoding |

Run on the distinct objects found in DSS 6.5.1's source tree, which mixes real and made-up ones. Only totals are kept:

| Object | Total | Do not decode | Do not re-encode to the same bytes |
| --- | --- | --- | --- |
| Certificates | 6762 | 1 (integer not in DER) | 77 |
| CRLs | 242 | 11 (all v1) | 0 |
| `BasicOCSPResponse` | 365 | 4 (3 times with fractions, 1 wrong version number) | 8 |

None used indefinite lengths. Also there:

- 21 CRLs carry an IDP, none of them indirect or limited to some reasons. None is a delta CRL.
- 242 of the 362 single responses have no `nextUpdate`.
- 339 of those 362 identify the certificate with SHA-1.
- 15 responses embed no certificate, so the responder's has to come from elsewhere.
- 22 certificates mark `qcStatements` critical, 3 `inhibitAnyPolicy` and 5 `privateKeyUsagePeriod`.

**Re-encoding is a trap.** Neither crate keeps the signed bytes. `x509-cert` rewrites a `GeneralizedTime` validity before 2050 as `UTCTime` (66 of the 77 certificates) and drops explicit defaults. A signature checked over `tbs_certificate().to_der()` then fails on a good certificate. Signatures must be verified over the bytes received.

This already touches rades (inferred from reading the code, not reproduced in it): `Certificate` keeps only the decoded value, and `CertId::binds` hashes `to_der()`, as do the creation paths that embed the certificate. For those certificates the hash is not that of the original.

## What EN 319 102-1 asks of RFC 5280 §6

§5.2.6.4 step 4 takes **RFC 5280 §6.1 whole**, with two exceptions: the validity model, and the signing certificate's own validity period, which moves to step 7. It adds revocation checking of every certificate in the chain unless the constraints exempt it. §5.6.2.2.4 step 2a, for past validation, takes **§6.3.3 (b) to (l)**.

RFC 5280 itself sets the minimum:

| Piece | RFC 5280 | Needed in milestone (1) |
| --- | --- | --- |
| Signature, issuer name, revocation: §6.1.3 (a) | Mandatory | Yes |
| Validity of the CAs: §6.1.3 (a)(2) | Mandatory | Yes, in the shell model. The chain model is a "may" in EN 319 102-1 |
| Basic constraints, path length, `keyCertSign`: §6.1.4 (k) to (n) | Mandatory | Yes |
| Unknown critical extension: §6.1.4 (o), §6.1.5 (f) | Reject | Yes, with an explicit list of the known ones |
| Name constraints: §6.1.3 (b), (c), §6.1.4 (g) | `directoryName` MUST; e-mail, DNS, URI and IP SHOULD (§4.2.1.10). A critical constraint on a form that appears must be processed or the certificate rejected | Yes: `directoryName`, and reject the forms not processed |
| Policies: §6.1.3 (d) to (f), §6.1.4 (a), (b), (h) to (j), §6.1.5 (g) | Must recognize `certificatePolicies`, `policyConstraints` and `inhibitAnyPolicy` (§4.2). Mapping is optional (§6.1) | Yes, with the graph of RFC 9618, not the tree, which grows exponentially |
| Complete CRLs, v1 and v2 | MUST, if CRLs are supported (§5) | Yes |
| IDP scope: §6.3.3 (b)(2) | Part of the algorithm; CRLs of narrower scope are optional (§5) | Yes for the user, CA and attribute flags and the name match: such CRLs exist in the wild |
| Delta, indirect and `onlySomeReasons` CRLs | Optional (§5) | No. Detect and refuse, so the status stays unknown |

Constraints (TS 119 172-1 Table A.2 row m) may set the policy and name inputs of §6.1.1. RFC 5280 does not require every input to be settable, so their defaults are enough (any-policy, nothing inhibited, all names).

DSS checks name constraints and the policy tree, but its default policy reports both as warnings, and so does rades's `oracles/dss/policy.xml`. It does not fail a chain for them, so **it is no oracle for those two steps**. NIST's [PKITS][pkits] tests them, along with delta, indirect and partial CRLs. Whether its test data may live in the repo is not checked.

### Later RFCs

- **RFC 9608:** revocation is skipped if `noRevAvail` or `ocsp-nocheck` is present. `noRevAvail` in a CA certificate, or next to a CRL or OCSP pointer, makes the certificate invalid.
- **RFC 10007** (2026-06): a v3 CRL issuer must **have** `keyUsage` with `cRLSign`. RFC 5280 let its absence pass.
- **RFC 9618:** the policy graph. If policies are not processed, critical policy extensions must be rejected.
- **RFC 9925:** `id-alg-unsigned` is never a valid signature.
- **RFC 9654:** an OCSP nonce has at least 32 octets, and the responder may leave it out.

## OCSP rules to write

RFC 6960 §3.2 and §4.2.2.2. No crate does any of them.

1. The response is for the certificate asked about. The `CertID` must be recomputed **with the response's hash algorithm**, SHA-1 included.
2. The signer is one of: the CA that issued the certificate; a delegate; a responder the caller trusts locally (optional).
3. A delegate has `id-kp-OCSPSigning` in its extended key usage and is issued **directly** by that CA. Clients must recognize it only if signed by the same key as the certificate checked; a CA that uses another key cannot count on being recognized.
4. The delegate's own revocation: `ocsp-nocheck` waives it; otherwise its CRL or OCSP pointers say how; with neither, local policy decides.
5. EN 319 102-1 adds: the response must be issued within the validity of its issuer's certificate (step 4), and validation time outside it is `REVOCATION_OUT_OF_BOUNDS_NO_POE` (step 8).
6. Freshness (§5.2.5) uses `thisUpdate`, not `producedAt`. Without a constraint and without `nextUpdate` it is **FAILED**, so most of the responses above need a freshness setting. TS 119 172-4 uses 24 h for the signing certificate in one of its rule sets.

## Reuse in rades

- **`validation/verify.rs`** works as it is for certificates, CRLs and OCSP responses: `verify` takes the issuer's certificate, a `Scheme`, the bytes and the value, and `signature_scheme` maps the algorithm. Its limits carry over: no DSA, Ed448, brainpool 512, RSA keys marked as PSS or PSS with a different mask hash. Such a signature is `Unsupported`, not failed. A trust anchor must be a certificate, since `verify` takes no bare key.
- **`ber.rs`** already gives what the crates lack: elements that keep their bytes as received, and BER input.
- **`time_stamp.rs`** is the precedent: it declares its own RFC 3161 structures instead of using RustCrypto's `x509-tsp`, and checks a response without network.

## Recommendation

1. **Keep `x509-cert`** for certificates, names and extension values. Raise the requirement to `0.3.2`.
2. **Write the OCSP structures here**, as `time_stamp.rs` does: encode the request with `der`'s derive, read the response with `ber.rs`. They are few and frozen since 2013, while the crate is a release candidate, rejects fractions of a second and loses the signed bytes.
3. **Read the CRL envelope with `ber.rs`** and its extensions with `x509-cert`: it accepts v1, keeps the signed bytes and need not hold every entry of a large CRL in memory.
4. **Keep the received bytes in `Certificate`** before anything else, and verify and hash those.
5. **Write all of the logic here:** path building from the caller's certificates, §6.1 with the scope of the table above, §6.3.3 without delta, indirect or partial CRLs, the OCSP rules, name comparison.

### Rejected

- **`x509-ocsp` 0.3.0-rc.1.** It compiles today, and is the one to revisit when stable. It would save about a dozen structures and none of the rules.
- **`x509-ocsp` 0.2.1.** Stable, but on the previous `der`: two incompatible sets of X.509 types.
- **`x509_cert::crl::CertificateList`.** Fails on v1 CRLs and loses the signed bytes.
- **[`certval`][c-certval] 0.2.0-rc.6.** The nearest to complete: path building, §6.1, CRL, OCSP, tested on PKITS and x509-limbo. It is third-party, so ADR-0001 would have to be superseded; it is also a release candidate with MSRV 1.89, which does not build on rades's 1.87 (run). Its README declines the same CRL kinds as recommended here.
- **[`rustls-webpki`][c-webpki].** Third-party, for TLS, and its ISC license is not in `deny.toml`.
- **[`x509-verify`][c-verify].** Third-party, MSRV 1.88, only signatures, which `verify.rs` already checks.
- **Waiting for formats#838.** No work on it is visible.

## Bears on later decisions

**Validation material (API)**

- Certificates, CRLs and OCSP responses must come in as bytes and be kept as bytes.
- Certificates need a pool apart from the anchors, since responder and CRL issuer certificates may come from neither the signature nor the response.
- A `caIssuers` URL may return one DER certificate or a "certs-only" CMS in BER or DER (RFC 5280 §4.2.2.1). Accepting only the first pushes CMS parsing onto the caller.
- What is missing is named by `caIssuers`, `id-ad-ocsp` and CRL distribution point URLs, which may be LDAP.
- A nonce can only be checked by whoever kept the request. "Fetch and validate again" loses it unless the response is checked against its request first, as `TimeStampRequest::check` does.

**Scope of path validation**

- Past validation (milestone 3) reuses §6.3.3 with a control time instead of the current time. The time must be a parameter of every check from the start, and "revoked" must carry its date and reason.
- Steps 4, 7 and 8 give different sub-indications, so path validation must say **which** check failed on **which** certificate, not just fail.
- Revocation needs path validation of the CRL or OCSP issuer to the same anchor (§6.3.3 (f)), which in turn needs revocation. It needs a bound on that recursion.

## Not verified

- How often delta, indirect or partial CRLs appear in European CAs. DSS's corpus has none, but it is test material, not a census.
- The effect of re-encoding on a real rades validation.
- PKITS's terms of use.
- `certval` and `rustls-webpki` beyond their manifests and README.

[src]: https://github.com/RustCrypto/formats/tree/da62ba04602ff7cd81557a1834d2ed7450dd48c0
[c-cert]: https://crates.io/crates/x509-cert
[c-ocsp]: https://crates.io/crates/x509-ocsp
[c-certval]: https://crates.io/crates/certval
[c-webpki]: https://crates.io/crates/rustls-webpki
[c-verify]: https://crates.io/crates/x509-verify
[i838]: https://github.com/RustCrypto/formats/issues/838
[i2389]: https://github.com/RustCrypto/formats/issues/2389
[i2544]: https://github.com/RustCrypto/formats/issues/2544
[p2577]: https://github.com/RustCrypto/formats/pull/2577
[pkits]: https://csrc.nist.gov/projects/pki-testing

EN 319 102-1 is `[EN102-1]` and TS 119 172-1 is `[TS172-1]` in [the standards inventory](ades-standards-inventory.md). RFCs resolve at `https://www.rfc-editor.org/rfc/rfcNNNN`: 5280, 6960, 9608, 9618, 9654, 9925, 10007.
