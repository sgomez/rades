# rades

[![crates.io](https://img.shields.io/crates/v/rades.svg)](https://crates.io/crates/rades)
[![docs.rs](https://img.shields.io/docsrs/rades)](https://docs.rs/rades)
[![CI](https://github.com/sgomez/rades/actions/workflows/ci.yml/badge.svg)](https://github.com/sgomez/rades/actions/workflows/ci.yml)
[![License: EUPL-1.2](https://img.shields.io/crates/l/rades.svg)](https://github.com/sgomez/rades/blob/main/LICENSE)

AdES signature formats in pure Rust, written from the ETSI standards: CAdES, PAdES, XAdES, JAdES and ASiC, from B-B to B-LTA. The signing key never enters the crate: it hands out the data to sign and takes back the signature value, so any token, smart card or remote service can sign. It behaves the same on every platform Rust targets.

Its first consumer is [rFirma](https://github.com/sgomez/rfirma).

## Conformance

On GitHub this README describes `main`, which may be ahead of the last release: [crates.io](https://crates.io/crates/rades) shows the README of each published version.

### Signing

| Format | B-B | B-T | B-LT | B-LTA |
| --- | --- | --- | --- | --- |
| CAdES | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/cades-bb-matrix.md) | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/cades-bb-matrix.md) | — | — |
| PAdES | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/pades-bb-matrix.md) | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/pades-bb-matrix.md) | — | — |
| XAdES | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/xades-bb-matrix.md) | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/xades-bb-matrix.md) | — | — |
| FacturaE | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/facturae-matrix.md) | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/facturae-matrix.md) | — | — |
| JAdES | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/jades-bb-matrix.md) | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/jades-bb-matrix.md) | — | — |
| ASiC | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/asic-bb-matrix.md) | ⭐ [complete](https://github.com/sgomez/rades/blob/main/docs/asic-bb-matrix.md) | — | — |

Each level's cell links to its requirements matrix, which names what is covered and the milestone of the rest.

### Validation

| Format | B-B | B-T | B-LT | B-LTA |
| --- | --- | --- | --- | --- |
| CAdES | ✅ | ✅ | — | — |
| PAdES | ✅ | ✅ | — | — |
| XAdES | ✅ | ✅ | — | — |
| FacturaE | ✅ | ✅ | — | — |
| JAdES | ✅ | ✅ | — | — |
| ASiC, ASiC-E with CAdES included | ✅ | ✅ | — | — |

✅ means done as [the roadmap](https://github.com/sgomez/rades/blob/main/docs/roadmap.md#done-means) defines a validation item. A B-LT or B-LTA signature is judged as B-T: the revocation data it embeds and its archive time stamps are not used yet.

Each format's `validate`, with its [`validation::Context`](https://docs.rs/rades/latest/rades/validation/struct.Context.html), gives for every signature, countersignature and time stamp its typed findings and one [`Verdict`](https://docs.rs/rades/latest/rades/validation/struct.Verdict.html): EN 319 102-1's indication (`TOTAL-PASSED`, `TOTAL-FAILED` or `INDETERMINATE`) and sub-indication, by the process for signatures with time (§5.5), with the findings that caused it ([ADR-0008](https://github.com/sgomez/rades/blob/main/docs/adr/0008-basic-validation-reports-findings.md)). Documents and containers have no verdict, and a signature that fails to verify is still read.

**`TOTAL-PASSED` depends on the trust anchors you give**: it says that the chain reaches one of them, not that the signature is qualified or that you should trust whoever signed. Without any, an altered signature is still `TOTAL-FAILED` and an intact one `INDETERMINATE`. rades opens no connection: you give the CRLs and OCSP responses, and [`missing`](https://docs.rs/rades/latest/rades/validation/enum.MissingMaterial.html) lists what to fetch and from where. The [constraints](https://docs.rs/rades/latest/rades/validation/struct.Constraints.html) are strict by default; from 2027-01-01 that makes a chain signed with RSA under 3000 bits `INDETERMINATE` unless you move its end date. The validation data a signature embeds (B-LT), archive time stamps, its signature policy and trusted lists are not judged yet.

For XAdES, FacturaE and their containers the report also says what each signature covers and leaves uncovered. General XPath, general XPath Filter 2.0, XSLT and the OOXML transform are reported as unsupported. brainpoolP512r1, FRP256v1, MD5 and MD2 are read and reported as unsupported.

PDF revisions: [`pades::Document::revisions_after_signing`](https://docs.rs/rades/latest/rades/pades/struct.Document.html#method.revisions_after_signing) lists what changed after each signature, to warn a person before co-signing, and `validate` adds a finding for each change that a certification, a field lock or the general rule does not allow ([ADR-0009](https://github.com/sgomez/rades/blob/main/docs/adr/0009-pdf-revisions-judged-by-their-changes.md)).

PAdES B-B and B-T cover visible signatures and encrypted PDFs. They leave out, on purpose, certified attributes, a policy next to a reason, the PAdES-E profiles, `adbe.*` signatures and document time stamps on a PDF with no signature.

JAdES B-B and B-T leave out Ed448 and `sigD` by `HttpHeaders`, which rades reads raw but never writes or builds on. [The matrix](https://github.com/sgomez/rades/blob/main/docs/jades-bb-matrix.md) names every other exclusion.

A visible signature draws text, a JPEG rubric or both, upright on any page, on one or several pages as one signature. The text is Courier, not embedded, in WinAnsi: other characters come out as `?`. The rubric is gray or three-component, and CMYK is refused; the EXIF orientation is not applied. A stamp may break PDF/A, which [the measurements](https://github.com/sgomez/rades/blob/main/docs/pades-pdfa.md) detail.

Encrypted PDFs open with the password of their user or of their owner, and are signed under their own encryption, which never changes, following their permissions. Revision 5, public-key handlers and crypt filters chosen by a single stream are left out. rades does not apply SASLprep to passwords, so one with `ª`, `º` or other characters that it changes may not open a PDF encrypted with AES-256.

XAdES B-B and B-T are created in the four packagings (enveloped, enveloping, detached and internally detached), with co-signatures, both countersignatures, content time stamps and augmentation to B-T, and [`xades::Document`](https://docs.rs/rades/latest/rades/xades/struct.Document.html) reads the signatures of any XML. [Every case of TS 119 134-2](https://github.com/sgomez/rades/blob/main/docs/xades-bb-matrix.md#ts-119-134-2) for B-B and B-T is covered or excluded with its reason. They leave out, on purpose, certified attributes and signed assertions, general XPath and XPath Filter 2.0 (a fixed filter that leaves out every signature is the only one), XSLT, the OOXML transform, an element with no identifier, DOCTYPEs and XML 1.1, commitment qualifiers, and any property that EN 319 132-1 forbids in a new signature. The XML is never serialized again: rades only inserts, so the rest of the file keeps its bytes. Reading a signature says nothing about its validity, which [`Document::validate`](https://docs.rs/rades/latest/rades/xades/struct.Document.html#method.validate) judges.

ASiC B-B and B-T are created in the three forms EN 319 162-1 gives levels (ASiC-S with CAdES, ASiC-S with XAdES and ASiC-E with XAdES), with co-signatures, added data objects in an ASiC-E and augmentation to B-T, through [`asic::Container`](https://docs.rs/rades/latest/rades/asic/struct.Container.html), which also opens any container, including DSS's and AutoFirma's. [Every case of TS 119 164-2](https://github.com/sgomez/rades/blob/main/docs/asic-bb-matrix.md#ts-119-164-2-cases) for B-B and B-T in these forms is covered or excluded with its reason. They leave out, on purpose, creating ASiC-E with CAdES and the containers that hold only a time stamp (M5b), `ASiCArchiveManifest`, OpenDocument, merging containers, signing `manifest.xml`, and the older forms, which are read and not created. Every entry rades did not write is copied byte for byte when a container changes. Opening a container says nothing about the validity of its signatures, which `validate` judges for every form, ASiC-E with CAdES over each `ASiCManifest` and the files it lists ([matrix](https://github.com/sgomez/rades/blob/main/docs/asic-e-cades-validation-matrix.md)). AutoFirma's ASiC-S with XAdES has a hash failure, in DSS too: its manifest holds the data object where its digest belongs.

**The AGE 1.9 recipe** ([`Document::sign_age`](https://docs.rs/rades/latest/rades/xades/struct.Document.html#method.sign_age)) writes `SigningCertificate`, `SignerRole` and `SignatureProductionPlace` in their v1 form under the AGE signature policy 1.9, enveloped or internally detached, because `@firma`'s validators (VALIDe among them) reject `SigningCertificateV2` under that policy. EN 319 132-1 forbids those properties in a new signature, so the result is not baseline ([ADR-0005](https://github.com/sgomez/rades/blob/main/docs/adr/0005-age-1-9-recipe-with-v1-properties.md)). Use it only where a validator demands that policy; everywhere else sign baseline with `Document::sign_enveloped` and the other baseline entry points, which also take the AGE policy through `Options::signature_policy`.

```rust
use rades::xades::{AgeOptions, AgePackaging, Document, EnvelopedForm};
use rades::{Certificate, SignatureAlgorithm, DigestAlgorithm, SignatureValue, SigningTime};

fn sign_invoice(xml: &[u8], certificate_pem: &str, now: u64) -> Result<Vec<u8>, rades::Error> {
    let certificate = Certificate::from_pem(certificate_pem)?;
    let pending = Document::open(xml)?.sign_age(
        AgePackaging::Enveloped(EnvelopedForm::Alone),
        "text/xml",
        &certificate,
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(now)?,
        &AgeOptions::default(),
    )?;
    let values: Vec<SignatureValue> = pending
        .data_to_sign()
        .iter()
        .map(|data| SignatureValue::new(sign_with_the_key(data.bytes())))
        .collect();
    pending.complete(&values)
}
```

**The FacturaE recipe** ([`Document::sign_facturae`](https://docs.rs/rades/latest/rades/xades/struct.Document.html#method.sign_facturae)) signs a FacturaE 3.2, 3.2.1 or 3.2.2 invoice enveloped, under policy 3.1 with its SHA-1 hash, inclusive C14N 1.0 and a signed `KeyInfo`, optionally with the signer's role (`emisor`, `receptor` or `tercero`). It writes only baseline properties, and B-T is the ordinary augmentation. It leaves out, on purpose, versions 3.0 and 3.1, RSA-PSS and SHA-3, validating the invoice against its schema, and XAdES-X-L (F-51). [Its matrix](https://github.com/sgomez/rades/blob/main/docs/facturae-matrix.md) names the test of each requirement. The ETSI conformance checker reports no error or warning on nine invoices, two of them B-T, VALIDe accepts the signature as a valid XAdES-EPES with every check correct, and the FACe test environment's supplier validator verifies it with no error in format, signature or administrative centres. Neither VALIDe nor FACe has been tried with B-T, and FACe's list of accepted signatures does not include it.

| Mark | Meaning |
| --- | --- |
| — | Not started |
| 🟡 | In progress: a *shall* row is missing |
| ✅ | Conformant, as [the roadmap](https://github.com/sgomez/rades/blob/main/docs/roadmap.md#done-means) defines it: every *shall* row covered, DSS and the ETSI conformance checker validate it |
| ⭐ | Complete: every *should* and *may* row is covered too, or left out on purpose |

The signature and digest algorithms are those of [`SignatureAlgorithm`](https://docs.rs/rades/latest/rades/enum.SignatureAlgorithm.html) and [`DigestAlgorithm`](https://docs.rs/rades/latest/rades/enum.DigestAlgorithm.html). SHA-1 is past its TS 119 312 end date: it is signed with only when the options' `legacy_digests` lists it, and JAdES cannot express it. [`cades::decode`](https://docs.rs/rades/latest/rades/cades/fn.decode.html) reads the signers and attributes of a CAdES signature, in BER or DER, without validating it: a signature that decodes may still be invalid. [`time_stamp`](https://docs.rs/rades/latest/rades/time_stamp/index.html) builds RFC 3161 requests and checks their responses, without network access.

## Usage

```toml
[dependencies]
rades = "0.5"
```

```rust
use rades::cades::{self, Content, Options};
use rades::{
    Certificate, DigestAlgorithm, SignatureAlgorithm, ExplicitPolicy, SignatureValue,
    SigningTime,
};

fn sign_document(document: &[u8], certificate_pem: &str, now: u64) -> Result<Vec<u8>, rades::Error> {
    let certificate = Certificate::from_pem(certificate_pem)?;
    let options = Options::default().signature_policy(ExplicitPolicy::age_v1_9());
    let pending = cades::sign(
        Content::Detached(document),
        &certificate,
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(now)?,
        &options,
    )?;
    let values: Vec<SignatureValue> = pending
        .data_to_sign()
        .iter()
        .map(|data| SignatureValue::new(sign_with_the_key(data.bytes())))
        .collect();
    pending.complete(&values)
}
```

`DataToSign` also gives its `digest` and `digest_info`, for keys that sign a precomputed hash. The signing time is a value, so the same inputs give the same signature. [`cades::co_sign`](https://docs.rs/rades/latest/rades/cades/fn.co_sign.html) adds a signer to a finished signature in the same two phases, and [`cades::countersign`](https://docs.rs/rades/latest/rades/cades/fn.countersign.html) signs over the signers you pick from its signer tree, with one data to sign for each.

To raise a signer to B-T, send the request of [`cades::signature_time_stamp_request`](https://docs.rs/rades/latest/rades/cades/fn.signature_time_stamp_request.html) to your TSA, check its response, and give the token to [`cades::add_signature_time_stamp`](https://docs.rs/rades/latest/rades/cades/fn.add_signature_time_stamp.html).

```rust
use rades::cades::{self, SignerPath};
use rades::DigestAlgorithm;

fn time_stamp(signature: &[u8], rng: &mut impl rand_core::CryptoRng) -> Result<Vec<u8>, rades::Error> {
    let signer = SignerPath::signer(0);
    let request = cades::signature_time_stamp_request(signature, &signer, DigestAlgorithm::Sha256, None, rng)?;
    let response = post_to_your_tsa(request.as_bytes());
    let token = request.check(&response)?;
    cades::add_signature_time_stamp(signature, &signer, &token)
}
```

The HTTP call is yours: rades has no network code, and `check` does not verify the token's signature or the TSA's chain.

## Platforms

Pure Rust, with no system libraries: the CI runs the tests on Linux, macOS and Windows.

The minimum supported Rust version is 1.87.

## Security

Report vulnerabilities privately, as [`SECURITY.md`](https://github.com/sgomez/rades/blob/main/SECURITY.md) explains.

## Contributing

See [`CONTRIBUTING.md`](https://github.com/sgomez/rades/blob/main/CONTRIBUTING.md).

## License

Copyleft: free software under the [EUPL-1.2](https://github.com/sgomez/rades/blob/main/LICENSE).
