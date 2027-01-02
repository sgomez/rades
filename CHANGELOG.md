# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.2](https://github.com/sgomez/rades/compare/v0.5.1...v0.5.2) - 2027-01-02

### Fixed

- refuse more than one commitment type per signer in cades and pades

## [0.5.1](https://github.com/sgomez/rades/compare/v0.5.0...v0.5.1) - 2026-12-31

### Fixed

- *(asic)* refuse to change a file that a signature or time stamp covers

## [0.5.0](https://github.com/sgomez/rades/compare/v0.4.0...v0.5.0) - 2026-12-31

### Added

- *(validation)* validation constraints and waived findings
- *(validation)* report what is missing, and document the fetching loop
- *(validation)* judge document and content time stamps in the verdict
- *(validation)* judge revocation with OCSP
- *(validation)* judge signatures at best-signature-time
- *(validation)* freshness, bounds and exemptions of revocation data
- *(validation)* check name constraints and certificate policies
- *(validation)* judge revocation with CRLs
- *(validation)* validate the certification path
- *(validation)* a verdict for every signature and time stamp
- *(validation)* add caIssuers downloads and find absent signing certificates
- *(ocsp)* build OCSP requests and read OCSP responses
- *(validation)* build a chain to a trust anchor
- *(validation)* read CRLs
- *(asic)* judge the time stamps of an ASiC-E over their manifest
- *(asic)* report manifests that do not conform and two for one signature
- *(asic)* report the digest algorithms of an ASiCManifest and bound its findings
- *(asic)* judge each CAdES signature over its ASiCManifest and the files it lists
- *(asic)* read the ASiCManifest once and report its two deviations
- *(xades)* report the coverage of each signature
- *(xades)* check the members of a signed manifest
- *(asic)* validate the XAdES signature files of a container
- *(xades)* judge the signature and content time stamps
- *(xades)* report the references that cannot be evaluated, and signature wrapping
- *(xades)* validate countersignatures under the signature they countersign
- *(xades)* validate detached documents
- *(xades)* find the signing certificate and read XAdES 1.1.1 and 1.2.2
- *(xades)* verify SHA-224 and brainpool XML signatures
- *(xades)* read documents in ISO-8859-2, ISO-8859-15 and windows-1252
- *(xades)* validate the signatures of an XML document
- *(pades)* ask for the changes before co-signing, and declare M13b done
- *(pades)* explain the findings about changes in DSS's PDFs
- *(pades)* judge the field locks of each signature
- *(pades)* find the revisions that cannot be analysed
- *(pades)* name the changes to scripts, actions and attachments
- *(pades)* find earlier signatures altered or removed
- *(pades)* name the form fields a revision fills in, redraws or adds
- *(pades)* name the pages a revision adds, removes or alters
- *(pades)* name the annotations a revision adds, modifies or removes
- *(pades)* find the changes that a signature does not allow
- *(pades)* name the changes that signing and augmentation make
- *(pades)* list what each revision after the first signature changed
- *(pades)* validate the CMS of an unknown /SubFilter
- *(validation)* verify Ed25519 JWS signatures and report weak keys
- *(jades)* report the time stamps of a signature
- *(asic)* validate a container into one report per signature file
- *(pades)* validate the signatures and document time stamps of a PDF
- *(validation)* judge time-stamp order and times at genTime
- create SHA-1 signatures only from a legacy list
- *(validation)* verify ECDSA on brainpoolP256r1 and brainpoolP384r1
- *(jades)* validate signatures into a report of findings
- *(cades)* report the time stamps of a signature
- *(cades)* tolerate foreign CMS oddities as defects
- *(cades)* [**breaking**] report weak and unsupported algorithms
- *(validation)* judge the claimed signing time and certificate validity
- *(cades)* report identification and format findings
- *(cades)* validate signatures into a report of findings
- *(certificate)* add subject, issuer, serial and validity accessors

### Fixed

- keep the bytes of a certificate as received
- *(pades)* judge a signature that the form lists later from the revision it covers
- *(xades)* accept a serial number with any number of leading zeros
- *(validation)* leave unchecked time stamps out of the findings on time order
- *(jades)* share the token checks the containers use

### Performance

- *(validation)* hash the content of many signatures and time stamps once

## [0.4.0](https://github.com/sgomez/rades/compare/v0.3.0...v0.4.0) - 2026-12-19

### Added

- *(jades)* augment signatures to B-T by SignerPath (O-11)
- *(jades)* countersign signatures by SignerPath (O-10)
- *(jades)* co-sign a JWS (O-04)
- *(jades)* sign and read several documents with sigD
- *(jades)* kid, x5t#o, certificate chain and cty
- *(jades)* sign and read signer roles in srAts
- *(jades)* sign and read a content time stamp in adoTst
- *(jades)* sign and read the place of signing in sigPl
- *(jades)* sign and read commitment types in srCms
- *(jades)* list the defects of a signature and measure DSS's corpus
- *(jades)* signature policy (sigPId and sigPSt)
- *(jades)* sign a detached payload and with b64:false
- *(jades)* read EdDSA and Ed25519 as SignatureAlgorithm::Ed25519
- *(jades)* open a JWS in any serialization
- *(jades)* sign an attached payload in the three serializations
- *(asic)* add data objects and signatures to an ASiC-E
- *(asic)* ASiC-E with XAdES and manifest.xml
- *(asic)* co-sign an ASiC-S inside its one signature file
- *(asic)* augment a signature in a container to B-T
- *(asic)* sign an ASiC-S with XAdES at B-B
- *(asic)* sign an ASiC-S with CAdES at B-B
- *(asic)* report deviations and measure opening against DSS and AutoFirma
- *(asic)* open a container

### Changed

- *(jades)* [**breaking**] sign with Ed25519 and drive any format through Pending

### Fixed

- *(json)* check duplicate member names in linear time
- *(zip)* refuse bytes after the last deflate block of an entry

### Changed

- **Breaking:** `SignatureAlgorithm::digest_algorithm()` returns `Option<DigestAlgorithm>`, `None` for Ed25519: call `.expect(..)` or match where the algorithm is known to hash
- **Breaking:** `DataToSign::digest()` returns `Result<Vec<u8>, Error>`, and both it and `digest_info()` fail with `Error::AlgorithmWithoutDigest` for Ed25519, which signs `bytes()` itself: add `?` where a key signs a digest
- **Breaking:** `SignatureAlgorithm` gains `Ed25519`; it is `#[non_exhaustive]`, so a match with a wildcard arm needs no change

### Added

- *(jades)* `jades::sign`: JAdES B-B in compact, flattened and general JSON serialization, `Jws::open` to read any JWS, co-sign, countersign and augment a signature to B-T
- *(jades)* JAdES B-B and B-T complete in the three serializations, with [their requirements matrix](docs/jades-bb-matrix.md)
- *(jades)* Ed25519 as `EdDSA`; CAdES, PAdES and XAdES refuse it with `Error::AlgorithmNotInFormat`
- The trait `Pending`, implemented by every format's `PendingSignature`, so one function drives the key over any of them
- *(asic)* `asic::Container`: create ASiC-S with CAdES, ASiC-S with XAdES and ASiC-E with XAdES at B-B, open any container, list its data objects, signature files and deviations, co-sign, add data objects to an ASiC-E and augment a signature to B-T
- *(asic)* ASiC B-B and B-T complete in the three baseline forms, with [their requirements matrix](docs/asic-bb-matrix.md)

## [0.3.0](https://github.com/sgomez/rades/compare/v0.2.0...v0.3.0) - 2026-12-18

### Added

- *(xades)* FacturaE B-T vectors and co-signature refusal
- *(xades)* FacturaE signer role
- *(xades)* FacturaE 3.2 and 3.2.1 invoices, and the recipe's refusals
- *(xades)* FacturaE B-B: sign_facturae over a 3.2.2 invoice, with no role
- *(xades)* FacturaE policy v3.1 constant and AutoFirma invoice fixture
- *(xades)* IndividualDataObjectsTimeStamp over the signed objects named by position
- *(xades)* commitment type for some signed data objects
- *(xades)* add a SignaturePolicyStore to a finished signature
- *(xades)* read the scope of a commitment type
- *(xades)* sign under the AGE 1.9 recipe with v1 properties
- *(xades)* sign an internally detached element and choose the insertion point
- *(xades)* countersign signatures of the signer tree, enveloped or detached
- *(xades)* augment a signature to B-T
- *(xades)* co-sign enveloping and detached signatures
- *(xades)* co-sign the open enveloped form, protecting earlier signatures
- *(xades)* add a content time stamp to the pending signature
- *(xades)* sign a ds:Manifest one level deep
- *(xades)* sign the KeyInfo
- *(xades)* sign a production place and claimed roles
- *(xades)* sign with commitment types by URI
- *(xades)* sign enveloped B-B through Document
- *(xades)* sign under an explicit signature policy
- *(xades)* sign detached B-B and envelop several objects
- *(xml)* evaluate same-document references and match the corpus's signatures
- *(xades)* sign enveloping B-B, with the DSS comparison
- *(xades)* read signatures
- *(xml)* the six canonicalizations
- *(xades)* open an XML

### Changed

- *(policy)* [**breaking**] name an explicit policy by OID, URI or both
- [**breaking**] commitment types with an OID and a URI

### Fixed

- *(xades)* lint and the DSS comparison of the FacturaE versions
- *(xades)* write no DataObjectFormat for the references inside a ds:Manifest
- *(xades)* keep the empty root's end tag and split the error display and the matrix

Released as 0.3.0.

### Changed

- *(policy)* [**breaking**] `ExplicitPolicy` is named by a `PolicyIdentifier`, an OID, a URI or both: `identifier()` returns it, and CAdES and PAdES refuse a URI alone with `Error::PolicyWithoutOid`
- **Breaking:** `CommitmentType` carries what each format writes: the six named types of TS 119 172-1 have their OID and their URI, and `Other` takes an `OtherCommitmentType`, named by an OID, a URI or both. `CommitmentType::oid` returns an `Option`, `uri` is new, the type is no longer `Copy`, and `CommitmentTypeIndication::commitment_type` returns a reference. CAdES and PAdES refuse a type with a URI alone with `Error::CommitmentTypeWithoutOid`, before any data to sign.

## [0.2.0](https://github.com/sgomez/rades/compare/v0.1.0...v0.2.0) - 2026-12-14

### Added

- *(pades)* warn about a stamp before signing
- *(pades)* reach B-T on an encrypted PDF
- *(pades)* repeat the stamp on several pages
- *(pades)* follow the permissions of an encrypted PDF
- *(pades)* sign encrypted PDFs
- *(pades)* tell which PDF/A a file declares, and measure what a stamp does to it
- *(pades)* open PDFs encrypted with AES-256
- *(pades)* preview a stamp without a document
- *(pades)* open PDFs encrypted with RC4 and AES-128
- *(pades)* draw the rubric of a stamp
- *(pades)* show a stamp in an existing signature field
- *(pades)* show a text stamp in a new signature field
- *(pades)* tell where the pages and the signature fields are
- *(pades)* add a document time stamp to a signed PDF
- *(pades)* add a content time stamp to the pending signature
- *(pades)* apply and respect field locks
- *(pades)* time-stamp a signature in its reserved space
- *(pades)* certify a PDF and respect its certification
- *(pades)* sign an existing empty signature field
- *(pades)* declare Adobe extension level 8 in PDF 1.7 files
- *(pades)* sign PDFs with cross-reference and object streams
- *(pades)* dictionary texts and optional CMS attributes
- *(pades)* sign a PDF at B-B in a new invisible field
- *(pades)* open PDFs with cross-reference and object streams
- *(pades)* read the signatures a PDF already has
- *(pades)* open a PDF with classic tables and list its signature fields
- *(cades)* augmentation to B-T
- *(cades)* content time stamp
- *(cades)* countersign the signers of a signature
- *(cades)* co-sign an existing signature
- *(time-stamp)* time-stamp client without network access
- *(cades)* add the policy document to a finished signature
- *(cades)* read a policy URI as UTF8String and zero policy hashes
- *(cades)* commitment-type-indication
- *(cades)* signer location and claimed roles
- *(cades)* decode signatures in BER

### Changed

- *(pades)* [**breaking**] take an rng to sign a PDF, and tell encryption errors apart
- *(cades)* [**breaking**] stop creating the implied policy

### Fixed

- *(pades)* keep new annotations out of the /Kids of a field
- *(pades)* open the preview seed with no password
- *(pades)* choose a field name that an Exclude lock allows, whatever its number
- *(pades)* satisfy clippy in the signature reader
- *(cades)* refuse to sign with claimed attributes that are not roles
- *(cades)* never drop signer attributes in silence
- *(cades)* build the signer location on Rust 1.85
- *(cades)* check the content time stamp in build and refuse it on countersignatures

### Added

- `pades::Document` opens PDFs encrypted with RC4, AES-128 or AES-256 (revisions 2, 3, 4 and 6 of the standard security handler): `open` tries the empty password, `open_with_password` takes that of the user or of the owner, and `is_encrypted` tells them apart. A password that SASLprep would change, such as one with `ª` or `º`, may not open a file of revision 6.
- `pades::Document::sign` signs and certifies encrypted PDFs opened with the password of their owner, in a new field or an existing one. The encryption stays as it is and the revision is encrypted with it. With the password of the user, `/P` is followed (ISO 32000-1, Table 22) and a missing permission is `PdfError::OperationNotPermitted` before any data to sign; `Document::permissions` answers it beforehand, and the owner's password allows everything.
- `pades::Document::add_signature_time_stamp` and `document_time_stamp` reach B-T on encrypted PDFs, under the permissions: a signature time stamp as an existing field, a document time stamp as a new one. The first changes only the reserved space and uses the password the PDF was opened with; the second encrypts its revision but for its `/Contents`.
- `pades::Options::stamp` makes a signature visible: a `Stamp` shows a text in a box of a page, in a new signature field, upright on a turned page.
- A `pades::Stamp` with several places shows on all of those pages as one signature: the pages without its field get copies, as locked annotations. They need bit 6 of `/P` in an encrypted PDF (`Permissions::stamp_copies`), and are `PdfError::AnnotationsForbidden` after a certification or a lock with `/P` 2.
- `pades::Options::stamp` next to `Options::field` draws the stamp in the box of the existing field.
- `pades::Stamp::rubric` draws a JPEG behind the text, or alone, centred and as large as the box allows. The EXIF orientation is not applied.
- `pades::Document::pages`, `signature_fields` and `check_stamp` say, before any PIN, what is seen of each page and its rotation, the page and box of each field, and what a stamp would not show as expected (`StampWarning`), with the same error as signing for what it would refuse.
- `pades::Stamp::preview` draws the stamp alone as a one-page PDF, with the code that signs.
- `pades::Document::pdfa` gives the PDF/A part and level that a file declares, and [`docs/pades-pdfa.md`](docs/pades-pdfa.md) what a stamp does to each part. PAdES B-B and B-T now cover visible signatures and encrypted PDFs, with the limits that the README names: Courier only, no SASLprep, and no revision 5 or public-key handlers.

### Changed

- **Breaking:** `pades::Document::sign` takes an `rng`, as `document_time_stamp` does, also on a PDF that is not encrypted.
- **Breaking:** `PdfError::Encrypted` is replaced by `PasswordNeeded`, `WrongPassword`, `OperationNotPermitted`, `DamagedEncryption` and `UnsupportedEncryption`, which names the encryption.

## [0.1.0] - 2026-10-22

### Added

- Initial release: CAdES B-B in two phases, the data to sign out and the signature value in, with the signing time injected.
- Signs detached or attached content, or a digest the caller computed.
- RSA PKCS#1 v1.5, RSA-PSS and ECDSA on P-256, P-384 and P-521, with SHA-2 or SHA-3 and `cms-algorithm-protection`.
- Optional `mime-type`, `content-hints`, `content-identifier` and `content-reference`, and the signer certificate, its chain or no certificate embedded.
- Signature policies: explicit, with every qualifier shape, or implied; the AGE policy v1.9 built in.
- AutoFirma's bare CMS and raw PKCS#1.
- `cades::decode` reads the signers and attributes of a CAdES signature, without validating it.

[0.1.0]: https://github.com/sgomez/rades/releases/tag/v0.1.0
