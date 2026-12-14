# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
