# DSS's validation cases and files for CMS and JWS signatures

Resolves [#455](https://github.com/sgomez/rades/issues/455), for the map [#451](https://github.com/sgomez/rades/issues/451). Measured 2026-12-19 on a checkout of DSS at tag 6.5.1, the version the oracles use, and rades at `486568a`.

DSS is LGPL and its files may hold real certificates, so this note has totals, reasons and our own cases only. A file is named by its path only when rades fails to read it.

## Method

- **Cases**: every concrete test class under a `validation` package of `dss-cades`, `dss-pades`, `dss-asic-cades` and `dss-jades`: 385. The 85 on evidence records are left out (not basic validation), which leaves **300**. Each one was sorted by the fault it asserts, from what it overrides of DSS's base test, which by default asserts a technically valid B-level; doubtful ones read by hand.
- **Files**: the resources those 300 classes load, 318 of them. 21 are not signatures (detached content, certificates, policy documents, constraint XML, images, HTML), which leaves **297 signature files, 294 distinct by SHA-256**.
- **Reading**: a throwaway program outside the repo ran rades' public read API on each file in place: `cades::decode`; `pades::Document::open` and the content of every signature field; `asic::Container::open` and every CAdES and time-stamp signature file; `jades::Jws::open`. A PDF counts as read when it opens and every signature in it decodes. Reading is all rades can do: it verifies nothing yet.

### What DSS's tests assert

DSS runs these tests with no trust anchor, so nearly every signature ends `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` whatever its fault. The tests therefore assert facts of the diagnostic data (signature intact, reference data found and intact, signing certificate identified, message imprint intact, structure valid), not an indication: **only 17 of the 300 assert a sub-indication and 21 any indication**. The sub-indications below are what EN 319 102-1 gives for the asserted fact, our reading; the oracle settles them on our reproductions.

## Cases by fault

Tests per format (CAdES / PAdES / ASiC with CAdES / JAdES), and signature files rades reads of those the group loads.

| Fault | Expected (EN 319 102-1) | Tests | Files read |
| --- | --- | --- | --- |
| Tampered content | `TOTAL_FAILED` `HASH_FAILURE` | 2 / 2 / 3 / 4 | 10 of 11 |
| Signed data missing (detached content absent, data object removed) | `INDETERMINATE` `SIGNED_DATA_NOT_FOUND` | 6 / 0 / 2 / 1 | 7 of 9 |
| Wrong signature value (bad `DigestInfo`, enveloped empty content, duplicated signed attributes) | `TOTAL_FAILED` `SIG_CRYPTO_FAILURE` | 1 / 3 / 0 / 0 | 3 of 4 |
| Missing or wrong signing certificate (none embedded, no reference, wrong `x5c` or digest) | `INDETERMINATE` `NO_SIGNING_CERTIFICATE_FOUND` | 2 / 7 / 1 / 1 | 10 of 11 |
| Expired or not-yet-valid certificate | `INDETERMINATE` `OUT_OF_BOUNDS_NO_POE` / `NOT_YET_VALID` | 0 / 0 / 0 / 0 | none |
| Weak, unsupported or mismatched algorithm (SHA-1 `/SubFilter`, unknown OID, a digest unlike the signature algorithm's) | `INDETERMINATE` `CRYPTO_CONSTRAINTS_FAILURE`, or `SIG_CRYPTO_FAILURE` | 7 / 7 / 1 / 2 | 16 of 17 |
| Broken time stamp (copied, duplicated, re-encoded, TSA certificate missing) | the token `FAILED`; the signature falls to the level below | 9 / 4 / 4 / 6 | 23 of 23 |
| Malformed structure (duplicated attributes, not ETSI, `crit` faults, overlapping `/ByteRange`, not a container, zip bomb) | `TOTAL_FAILED` `FORMAT_FAILURE`, or not read | 3 / 6 / 6 / 18 | 44 of 53 |
| Out of scope: PDF revisions (release 2), chain (M14/M16), policy | — | 8 | 7 of 8 |
| No fault asserted | `TOTAL_PASSED` given a trust anchor | 59 / 82 / 12 / 31 | 167 of 176 |

A file loaded by tests of two groups counts in both. Notes:

- **Expired and not-yet-valid certificates have no file.** DSS covers them only in signing and augmentation tests, with certificates its PKI factory generates on the fly (26 test classes over the four modules).
- **11 of the 23 broken time stamps** are archive or validation-data time stamps, above B-T.
- **Algorithms**: no file uses MD5 or MD2; 10 read signatures use SHA-1. 8 of the algorithm cases pair a message digest with a signature algorithm over another digest, SHA-2 and SHA-3 mixed.
- **JAdES's malformed cases** are mostly the `crit` and header defects that `just dss-jades` already matches.

## What rades reads

| Format | Validation tests | Signature files | Read |
| --- | --- | --- | --- |
| CAdES | 93 | 87 | 81 |
| PAdES | 115 | 111 | 101 |
| ASiC with CAdES | 29 | 40 | 36 |
| JAdES | 63 | 59 | 55 |
| **Total** | **300** | **297** | **273 (92 %)** |

### The 24 it does not

**Refused, as DSS refuses them (8)**: a CMS whose length runs past the end (`dss-cades/.../validation/malformed-cades.p7m`), a ZIP whose local header contradicts its central record (`dss-asic-cades/.../validation/malformed-container.asics`), three OpenDocument files (`open-document*.od?`), a JWS with a duplicated `sigT` (`dss-jades/.../validation/jades-with-double-sigt.json`), broken JSON (`malformed-jades-serialization.json`), and a CMS with a non-DER `INTEGER`, where DSS finds no signature (`dss-pades/.../validation/BadEncodedCMS.pdf`).

**Refused where DSS reads them (16)**, by reason:

| Reason | Files | Where |
| --- | --- | --- |
| Zero padding after a CMS file | 3 | `cades-double-signing-certificate.p7m`, `cades-duplicated-signed-attrs.p7m`, `dss-1188/Test.bin.sig` |
| PDF with an unusable cross-reference chain (`startxref` 0 or past the section, `/Prev` loop); DSS's PDF library repairs | 4 | `pdf-signed-corrupted.pdf`, `pades-5-signatures-and-1-document-timestamp.pdf`, `pades_infinite_loop.pdf`, `pades_opposite_infinite_loop.pdf` |
| Bytes other than padding after the CMS in `/Contents` | 2 | `DSS-2155.pdf`, `pdf-removed-pages.pdf` |
| The policy's hash algorithm is not a valid OID, which fails the whole CMS | 2 | `cades-level-b-sig-policy-invalid-digest-algo.p7m`, `pades-level-b-sig-policy-invalid-digest-algo.pdf` |
| Policy qualifiers not wrapped in their `SEQUENCE OF` | 1 | `dss-646/CAdES_A_DETACHED.csig` |
| `signer-location` postal address of the wrong type; DSS drops the field | 1 | `Signature-P-PK7-2.pdf` |
| `/SubFilter /PBAD.PAdES` | 1 | `AD-RB.pdf` |
| JWS whose payload is not a string (refused on purpose, as `just dss-jades` records) | 1 | `serialization-wrong-payload-type.json` |
| JWS JSON serialization with an empty `signatures`; DSS reads no signature | 1 | `jws-serialization-no-signatures.json` |

And one the other way: an ASiC-S ZIP with no signature file opens in rades; DSS refuses it as an unknown format.

Half of the 16 (zero padding, invalid policy OID, policy qualifiers, postal address) follow from one trait: one malformed attribute or a trailing pad fails the whole signature. The map's rule that "a signature that fails to verify is still read" asks for the opposite: decode what can be decoded and report the rest as a finding.

## Our reproductions

None of DSS's files can enter a manifest, and none would be judged usefully: they chain to no anchor of `tests/pki`. Each fault becomes a case of our own, made from `tests/pki`:

| Fault | Reproduction |
| --- | --- |
| Tampered content | Exists: 172 of the 180 `TOTAL_FAILED` lines of today's manifests are tampered copies. Pin each to its sub-indication |
| Signed data missing | A detached signature given no content; an ASiC-E with a data object removed |
| Wrong signature value | One byte of the value flipped; an RSA value over a malformed `DigestInfo`, made with `rades::pkcs1` and a test key |
| Signing certificate | A CMS with no `certificates` and an SID only; a JWS without `x5c`; a `signing-certificate-v2` digest of another certificate |
| Expired, not yet valid | Two new leaves in `tests/pki`, valid before and after the signing time |
| Algorithms | SHA-1 and MD5 signatures with the test keys, made outside rades (rades does not create them); an unknown signature OID; SHA-2 digest with a SHA-3 signature algorithm |
| Broken time stamp | A token of `tests/tsa` over other data; one copied from another signature; one re-encoded |
| Malformed | Duplicated `signing-time`, two `signing-certificate-v2`, overlapping `/ByteRange`, plus the 16 constructs above that rades refuses today |

## What the harness needs

Today `Dss.java` compares the indication and level only, and prints the sub-indication in the mismatch detail. A wrong-reason failure therefore passes: a tampered copy that DSS fails with `FORMAT_FAILURE` instead of `HASH_FAILURE` is `TOTAL_FAILED` all the same.

1. **The indication column takes an optional sub-indication**, `TOTAL_FAILED:HASH_FAILURE`, in the per-signature comma list the column already has. Without the suffix it means what it means today, so no existing line changes.
2. **`Dss.java`** adds `report.getSubIndication(id)` to the outcome of a signature whose line has a suffix and compares it; the `#dss-signatures` count line refuses a file whose lines have suffixes.
3. **`AutoFirma.java`** strips the suffix before mapping `TOTAL_PASSED` and `TOTAL_FAILED` to OK and KO; it already skips `INDETERMINATE`.
4. **Time stamps**: a line `#dss-time-stamp <file> <type> <indication>[:<sub-indication>]` for the tokens of a file, since a broken signature time stamp leaves the signature passed at B-B. `#dss-content-time-stamp` stays, as the imprint check it is.
5. **rades' side** reads the same line: the test that writes a fault's golden vector also asserts that rades reports the finding named after that sub-indication, so DSS and rades are judged on one seam.
6. **`oracles/README.md`** documents the suffix and the line.

## Recommendation

- Build release (1)'s fault cases as our own reproductions, one per row of the table above, each with a manifest line carrying the sub-indication; DSS's files stay a read-only check, as `just dss-jades` does for JWS.
- Add a corpus recipe for CMS (`just dss-cms <checkout>`) that reads the 297 files as above and fails below a floor, starting at 273 and raised as the 16 gaps close.
- Close the four attribute and padding gaps by reading tolerantly with a finding, not by refusing. Keep the eight refusals DSS shares.
- Leave PDF repair out: rades does not rebuild a cross-reference chain (the PAdES corpus note's decision).

Rejected:

- **Taking DSS's files or their expectations into the manifests**: the license and real certificates forbid it, and with no anchor of ours every verdict would be `NO_CERTIFICATE_CHAIN_FOUND`.
- **A fifth manifest column for the sub-indication**: the fourth, detached content, is optional, so a fifth is ambiguous.
- **A separate `#dss-sub-indication` line for signatures**: one fact split across two lines, which a file with several signatures cannot pair without repeating their order.
- **Mapping DSS's diagnostic booleans to findings without the oracle**: our reading of EN 319 102-1 above is a guess until DSS confirms it on a reproduction.

Open, for the spec: whether an expired certificate at B-B gives `OUT_OF_BOUNDS_NO_POE` or `OUT_OF_BOUNDS_NOT_REVOKED` under `oracles/dss/policy.xml`, which lowers missing revocation to a warning, and which sub-indication DSS gives an unknown signature algorithm. Both are for the first reproduction to settle.
