# Encrypted PDFs: which ones to sign and with what primitives

Research for [#127](https://github.com/sgomez/rades/issues/127), 2026-12-13. Nothing here is settled until the PAdES spec adopts it.

**UNVERIFIED** marks what was not read in its primary text. The main gap is ISO 32000-2, which defines revision 6: only its public errata were read.

## Answer in brief

- Sign PDFs under the standard security handler at revisions 2, 3, 4 and 6. Refuse the rest with a named error.
- Use RustCrypto `aes`, `cbc`, `md-5` and `rc4`, plus the `sha2` already present. All build on Rust 1.85.
- MD5 and RC4 are not only for old files: AES-128, the commonest variant in the samples, needs both to check a password.
- The owner password allows signing. User access allows what `/P` allows, as ISO 32000-1 says.

## 1. The variants

`V` selects the algorithm, `R` the revision of the standard handler, `CFM` the cipher of a crypt filter.

| V | R | Cipher | File key from | Defined in | Use in rades |
| --- | --- | --- | --- | --- | --- |
| 0, 3 | – | Undocumented, unpublished | – | [ISO1] Table 20: shall not be used or appear | Refuse |
| 1 | 2, 3 | RC4, 40 bits | MD5 | [ISO1] §7.6.2, §7.6.3 | Sign |
| 2 | 3 | RC4, 40 to 128 bits | MD5 | [ISO1] Tables 20, 21 | Sign |
| 4 | 4 | `V2` (RC4) or `AESV2` (AES-128-CBC) | MD5 | [ISO1] §7.6.3.1, Table 25 | Sign |
| 5 | 5 | `AESV3` (AES-256-CBC) | SHA-256 | Adobe extension, [EL3] §3.5 | Refuse |
| 5 | 6 | `AESV3` (AES-256-CBC) | SHA-256/384/512 and AES-128-CBC | ISO 32000-2 §7.6.4, known through [ERR]; base text UNVERIFIED | Sign |

- ISO 32000-1 stops at revision 4. EN 319 142-1 refers to ISO 32000-1 ([EN] §2.1), so revision 6 is outside the PDF version the EN profiles.
- PDF 2.0 deprecates revisions 1 to 5 ([ERR] §7.6.4.1).
- `R` is 3 with `V` 1 when a revision 3 permission is denied ([ISO1] Table 21). The key is still 40 bits, because `Length` only counts for `V` 2 and 3 (Table 20).
- `StmF` and `StrF` are independent and default to `Identity`, which leaves data unencrypted ([ISO1] Tables 20, 26). A stream can choose its own filter with `Crypt` (§7.6.5).
- `EncryptMetadata false` leaves the metadata stream in clear and changes the key ([ISO1] Table 21, Algorithm 2 step f).
- Public-key handlers (`Adobe.PubSec` and others) encrypt to the recipients' certificates and need the recipient's private key to open ([ISO1] §7.6.4.1).

### What each step needs

| Step | R2 to R4 | R6 |
| --- | --- | --- |
| File key | MD5 (Algorithm 2) | Hash of Algorithm 2.B, then AES-256-CBC, no padding, zero IV |
| Check the user password | RC4, plus MD5 from R3 (Algorithms 4 to 6) | Algorithm 2.B |
| Check the owner password | MD5 and RC4 (Algorithms 3, 7) | Algorithm 2.B |
| Check the permissions | – | AES-256-ECB on one block (`Perms`) |
| Strings and streams | Key per object by MD5, then RC4 or AES-128-CBC (Algorithm 1) | File key used directly, AES-256-CBC |

So **an AES-128 file cannot be authenticated without MD5 and RC4** ([ISO1] §7.6.3.3, §7.6.3.4). Dropping only RC4-encrypted files would save no dependency.

The R6 column was checked by experiment, not against the base text: a throwaway program on the four RustCrypto crates opened the 3 R6 files of the samples, and `Perms` matched `/P` in all of them.

### What is found in practice

Every PDF in the test resources of DSS 6.5.1 (`dss-pades*`) and of AutoFirma, counted by reading its trailer:

| Sample | PDFs | Encrypted | RC4-128 (V2 R3) | AES-128 (V4 R4) | AES-256 (V5 R6) | Others |
| --- | --- | --- | --- | --- | --- | --- |
| DSS | 251 | 8 | 1 | 6 | 1 | 0 |
| AutoFirma | 68 | 5 | 0 | 3 | 2 | 0 |

These are test files, not a survey of documents in circulation. No primary source for real-world frequency was found. They still show four things:

- 10 of the 13 keep objects in encrypted object streams, so finding the catalog or the form already needs decryption.
- 8 of the 13 open with the empty password. None of those 8 lets a user create a signature field; 5 let a user fill an existing one.
- The 3 R6 files have a `%PDF-1.7` header. "PDF 2.0 is out of scope" does not exclude them by itself.
- One R6 file pads `O` and `U` with zeros to 127 bytes instead of 48. Only the first 48 count.

One more DSS file carries `/Encrypt null`. A null entry equals an absent one ([ISO1] §7.3.9), so that file is not encrypted.

## 2. What the standards require when signing

[EN] §5.5:

- Encryption shall be applied **before** any signature. rades therefore never encrypts, decrypts or re-encrypts a whole document.
- All strings and streams shall be encrypted except the trailer `ID`, strings in the `Encrypt` dictionary, strings inside streams that are themselves encrypted, and **the hexadecimal string in `Contents` of a signature dictionary**.

The `Contents` exception is not in the list of [ISO1] §7.6.1. The EN states it, and so does ISO 32000-2 ([ERR] §7.6.2). It covers a document time stamp too, whose dictionary is a signature dictionary ([EN] §5.4.3).

### The incremental update

| Written by the signature | Encrypted? | Source |
| --- | --- | --- |
| `Contents` of the signature or time stamp | No | [EN] §5.5 |
| `ByteRange`, names, numbers, booleans | No, only strings and streams are | [ISO1] §7.6.1 |
| `M`, `Name`, `Reason`, `Location`, `ContactInfo`, field name `T` | Yes, with `StrF` | [EN] §5.5 |
| Appearance streams, fonts, images | Yes, with `StmF`, after their other filters | [ISO1] §7.6.2 |
| Strings of a catalog, page or form rewritten by the update | Yes, again | [EN] §5.5 |
| Object stream | As a whole; its strings not separately | [ISO1] §7.5.7 |
| Cross-reference stream and its dictionary | No | [ISO1] §7.5.8.2 |
| Trailer `ID` and `Encrypt` | No; carried over from the previous trailer | [ISO1] §7.5.6, Table 15 |

Consequences for the design (inferences from the rules above):

- The first `ID` element and `O`, `P` and `EncryptMetadata` feed the key up to R4, so the update must keep them as they are.
- Up to R4 the key depends on the object and generation number. An object moved out of an object stream, or renumbered, has to be encrypted under its new number. Direct strings use the number of the object that contains them.
- AES needs a random 16-byte IV per string and stream. It comes from the injected `CryptoRng` of ADR-0002.
- RC4 has no IV, so every string of one object, and each later version of it, reuses the keystream. The format imposes this.
- `ByteRange` covers the encrypted bytes as they sit in the file. Digesting them needs no password.
- When reading, `Contents` must be left alone only in signature dictionaries. An annotation's `Contents` is ordinary encrypted text. `Type` is optional in a signature dictionary ([ISO1] Table 252), so `ByteRange` beside `Contents` is the reliable sign.

## 3. Password and permission

Opening takes either password, and the reader tries the empty one first ([ISO1] §7.6.3.1). What follows depends on which one matched:

| Access | Sign in a new field | Sign in an existing empty field |
| --- | --- | --- |
| Owner password | Yes | Yes |
| User or empty password, R3 and later | Bits 4 **and** 6 of `/P` | Bit 6 **or** bit 9 |
| User or empty password, R2 | Bits 4 **and** 6 | Bit 6 |

Source: [ISO1] §7.6.3.1 and Table 22. The text adds that nothing in the encryption enforces the permissions, but that conforming readers shall respect them. This is separate from DocMDP.

A document time stamp in a field of its own is a new field, so by this table user access needs bits 4 and 6 for it. The EN exempts the time stamp from DocMDP ([EN] §5.4.3), not from `/P`.

Password text:

- Up to R4: PDFDocEncoding, padded or cut to 32 bytes ([EL3] Algorithm 3.2, [ISO1] Algorithm 2).
- R5: SASLprep, UTF-8, cut to 127 bytes ([EL3] Algorithm 3.2a). R6 does the same: UNVERIFIED in the ISO text, but PDFBox does it ([PBX]).

### What DSS and AutoFirma do

| | DSS 6.5.1 | AutoFirma |
| --- | --- | --- |
| Password | One, either kind | `ownerPassword`, else `userPassword`; either name accepts either password |
| User access | Follows `/P`, with the same bits as the table above | Refused: owner access required, `/P` ignored |
| On refusal | Separate errors for password and permission; the second can be configured | "Password needed" or "wrong password", also when the user password is right but not enough |
| Revisions | PDFBox backend: 2 to 6 | 2, 3, 4 and 6. Refuses 5 as unknown |
| Saving | Incremental | Incremental whenever a password is given |
| Source | [DSS-perm], [DSS-box], [DSS-test], [PBX] | [AF-util], [AF-session], [AF-reader], [AF-stamper] |

DSS with PDFBox can therefore judge every variant recommended here. rFirma already passes or asks for the password, so it needs the API to take one.

## 4. Crates

Versions on crates.io on 2026-12-13, all `MIT OR Apache-2.0`, which `deny.toml` already allows.

| Crate | Newest that builds on 1.85 | Newest | For | Maturity |
| --- | --- | --- | --- | --- |
| [`aes`] | 0.9.2 | 0.9.4 (Rust 1.89) | R4 AES, R6 | NCC Group audit, no significant findings; constant time |
| [`cbc`] | 0.2.1 | 0.2.1 | R4 AES, R6 | Small; no audit stated |
| [`md-5`] | 0.11.0 | 0.11.0 | R2 to R4 | README: broken, legacy interoperability only |
| [`rc4`] | 0.2.0 | 0.2.0 | R2 to R4 | README: broken, legacy interoperability only; no audit |
| `sha2` | 0.11.0 | 0.11.3 (Rust 1.88) | R6 | Already a dependency |

- They share `digest` 0.11, `cipher` 0.5 and `crypto-common` 0.2 with the current generation. A probe crate with the dependencies of `Cargo.toml` plus these four resolved and compiled on Rust 1.85.
- `aes` and `cbc` add six packages: themselves, `cipher`, `inout`, `block-padding` and `cpubits`. **`md-5` and `rc4` add only themselves.**
- `aes` 0.9.3 and later need Rust 1.89. Cargo's MSRV-aware resolver picks 0.9.2, and the requirement should stay `"0.9"`.
- None of the four has an advisory in RustSec.
- `ecb` is not needed: `Perms` is one block, which `aes` decrypts directly.

### The cost of MD5 and RC4

The cost is in how it reads, not in code or security:

- Here MD5 derives a key and RC4 hides text. Neither touches the signature: its digest covers the encrypted bytes, and MD5 signatures stay rejected by identifier in `src/cades/decode.rs`.
- rades adds no weakness. The file was already encrypted that way, and the EN forbids re-encrypting it once signed.
- The risks are an accidental use elsewhere and a scanner that flags the crates. Keeping both in one private module with a line saying why covers the first; the second has to be explained.

## Recommendation

For the PAdES spec:

1. **Sign** the standard handler with `V` 1, 2, 4 and 5 and `R` 2, 3, 4 and 6, including `Identity`, `EncryptMetadata false` and a `Crypt` filter per stream.
2. **Refuse, with a named error**, R5, `V` 0 and 3, other handlers and unknown crypt filter methods. Treat `/Encrypt null` as not encrypted.
3. **Add `aes`, `cbc`, `md-5` and `rc4`** as normal dependencies, with MD5 and RC4 confined to one private module for the PDF encryption. ADR-0001 and `CLAUDE.md` should name symmetric ciphers among the RustCrypto primitives.
4. **Never encrypt, decrypt or change the protection** of a document. Always write an incremental update, encrypted with the existing key, with `Contents` in clear.
5. **Take one optional password** as text in every operation that opens a PDF, augmentation included. Try the empty password when there is none, and find out whether it is the owner's or the user's.
6. **Follow `/P` for user access**, as in the table of section 3. Use separate errors for password needed, wrong password, operation not permitted and unsupported encryption. Offer no switch to ignore permissions.
7. **Encode the password** in PDFDocEncoding up to R4 and in UTF-8 for R6, without SASLprep. A password that SASLprep would change fails to open the file and nothing is damaged. The limit must be documented.
8. **Test** with our own files: one per cipher and revision, owner and user access, with and without object streams, and DSS as the judge of the signed result.

### Alternatives rejected

| Alternative | Why not |
| --- | --- |
| Refuse every encrypted PDF | Encrypted PDFs are in the scope rFirma needs to drop its Java bridge, and AutoFirma signs them |
| Only AES-256 (R6), to avoid MD5 and RC4 | Loses AES-128, 9 of the 13 sample files, and all that ISO 32000-1 defines |
| AES-128 and AES-256, without RC4 files | Saves nothing: AES-128 needs RC4 to check the password |
| MD5 and RC4 behind a Cargo feature | The commonest variant would fail by default, for two packages saved |
| R5 as well | No sample, deprecated, refused by AutoFirma. It is a small addition over R6 if a real file appears, and its text is public |
| Public-key handlers | Needs the recipient's private key inside the crate or another callback; no sample |
| Require the owner password, like AutoFirma | Stricter than ISO 32000-1, and refuses files whose author allowed signing |
| Ignore `/P` | Contradicts a "shall" of ISO 32000-1 §7.6.3.1 |
| Remove the encryption and then sign | Discards the author's protection, and breaks any earlier signature |
| `stringprep` for SASLprep | Not RustCrypto, brings three Unicode crates, for passwords rarely met |
| Our own MD5, RC4 or CBC | Against ADR-0001: primitives are not ours |

## For the maintainer

- **Permissions.** With recommendation 6, rades signs files that AutoFirma refuses: user access whose `/P` allows it. The standard supports it, but it is a visible difference in rFirma.
- **R6 and the scope.** R6 is defined by PDF 2.0, which the map excludes, but it is used in files marked 1.7. The recommendation reads the exclusion as covering PDF 2.0 documents, not this handler.
- **Partly encrypted files.** Taken literally, [EN] §5.5 asks for every string and stream to be encrypted, so a file with clear metadata or only its attachments encrypted does not conform before rades touches it. The recommendation signs it anyway, since an incremental update cannot repair it.
- **ISO 32000-2.** Before R6 is written, someone has to read §7.6.4 of the standard. The PDF Association offers it at no cost; its terms were not checked here (UNVERIFIED).

## Sources

- [EN]: EN 319 142-1 V1.2.1, §2.1, §5.4.3, §5.5.
- [ISO1]: PDF 32000-1:2008, Adobe's free copy of ISO 32000-1.
- [EL3]: Adobe Supplement to ISO 32000, BaseVersion 1.7, ExtensionLevel 3, June 2008. Adobe's own link refuses downloads; this is the archived copy of it.
- [ERR]: PDF Association, errata for ISO 32000-2:2020, clause 7. It quotes only the corrected passages.
- [AF-reader], [AF-stamper]: AutoFirma's own fork of iText, version 1.7, the one its build uses.

[EN]: https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.02.01_60/en_31914201v010201p.pdf
[ISO1]: https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/PDF32000_2008.pdf
[EL3]: https://web.archive.org/web/20100923045157/http://www.adobe.com/content/dam/Adobe/en/devnet/pdf/pdfs/adobe_supplement_iso32000.pdf
[ERR]: https://pdf-issues.pdfa.org/32000-2-2020/clause07.html
[DSS-perm]: https://github.com/esig/dss/blob/6.5.1/dss-pades/src/main/java/eu/europa/esig/dss/pdf/PdfPermissionsChecker.java
[DSS-box]: https://github.com/esig/dss/blob/6.5.1/dss-pades-pdfbox/src/main/java/eu/europa/esig/dss/pdf/pdfbox/PdfBoxDocumentReader.java
[DSS-test]: https://github.com/esig/dss/blob/6.5.1/dss-pades/src/test/java/eu/europa/esig/dss/pades/signature/suite/ProtectedDocumentsSignatureTest.java
[PBX]: https://github.com/apache/pdfbox/blob/3.0.8/pdfbox/src/main/java/org/apache/pdfbox/pdmodel/encryption/StandardSecurityHandler.java
[AF-util]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-crypto-pdf/src/main/java/es/gob/afirma/signers/pades/PdfUtil.java
[AF-session]: https://github.com/ctt-gob-es/clienteafirma/blob/bd9254be70004be095b1251b5a4af15b9d392dd9/afirma-crypto-pdf/src/main/java/es/gob/afirma/signers/pades/PdfSessionManager.java
[AF-reader]: https://github.com/ctt-gob-es/clienteafirma-external/blob/cb72572224e826fbce8a8a3c0f46b7ba2eee4a4a/afirma-lib-itext/src/main/java/com/aowagie/text/pdf/PdfReader.java
[AF-stamper]: https://github.com/ctt-gob-es/clienteafirma-external/blob/cb72572224e826fbce8a8a3c0f46b7ba2eee4a4a/afirma-lib-itext/src/main/java/com/aowagie/text/pdf/PdfStamperImp.java
[`aes`]: https://crates.io/crates/aes/versions
[`cbc`]: https://crates.io/crates/cbc/versions
[`md-5`]: https://crates.io/crates/md-5/versions
[`rc4`]: https://crates.io/crates/rc4/versions
