# DSS's PAdES cases and PDFs: coverage and PDF constructs

Resolves [#125](https://github.com/sgomez/rades/issues/125). Measured 2026-12-13 on a checkout of DSS at tag 6.5.1, the version the oracles use.

DSS is LGPL and its files may hold real certificates, so this note has totals, reasons and cases in our own words only. Its files are not named here.

## Method

- **Files**: every PDF under `src/test` of `dss-pades`, `dss-pades-pdfbox` and `dss-pades-openpdf`. All 251 are in `dss-pades`; the other two modules only have code. SHA-256 leaves **245 distinct files** (six have one copy each). Every figure below counts distinct files.
- **Parser**: a throwaway one that starts at the last `startxref`, follows `/Prev` and `/XRefStm`, inflates cross-reference and object streams and walks the form fields. It records each departure from ISO 32000-1 and says when it had to rebuild the cross-reference table by scanning, so *repaired* is never counted as *well formed*.
- **Checks**: PDFBox 3.0.8 and OpenPDF 1.3.43, the libraries DSS 6.5.1 uses, opened the same files. PDFBox ran in strict and in lenient mode and decrypted the encrypted files. Where they differ from our parser, the table says so.
- **CMS**: the outer structure and the attribute identifiers of each `/Contents` were decoded. No signature was verified.

The byte search that opened this ticket (251 PDFs, 203 with `/ByteRange`, 108 with `/ObjStm`, 10 with `/Encrypt`) becomes 245, 197, 105 and **8** (two files name `/Encrypt` and are not encrypted).

## PDFs by construct

| Construct | Files of 245 | Notes |
| --- | --- | --- |
| Classic cross-reference tables only | 135 | none has object streams |
| Cross-reference streams only | 85 | 84 have object streams |
| Hybrid (`/XRefStm`) | 19 | all have object streams; three repeat the same `/XRefStm` in a later table, which is not a loop |
| Cross-reference chain unusable | 6 | see [Damaged](#damaged-or-non-conforming) |
| Object streams | 105 | 84 + 19 + 2 damaged; `/Extends` in 5 |
| Several revisions | 184 | 55 have one, 6 cannot be counted; the longest has 53. The two sections of a linearized file count as one revision |
| Linearized | 40 | 16 untouched, 22 updated later, 2 damaged |
| Encrypted | 8 | 6 AES-128 (V4 R4), 1 AES-256 (V5 R6), 1 RC4-128 (V2 R3) |

No chain mixes tables and streams, hybrids aside: every update uses the kind of section it found.

**Filters.** Cross-reference streams use only `FlateDecode`; one file leaves them uncompressed. 32 of the 104 files that have them use PNG predictor 12, always with row type 2 (Up). All 303 object streams use `FlateDecode` with no predictor. `DCTDecode` (18 files), `CCITTFaxDecode` (3) and `ASCII85Decode` (1) appear only in page content and images, which signing never decodes. `LZWDecode`, `RunLengthDecode` and TIFF predictors do not appear.

**Cross-reference stream fields.** In 57 files `/W` gives the third field zero bytes, so its default applies.

**Encrypted.** Six open with the empty user password and two need one. Seven keep objects in encrypted object streams, so nothing in those, not even the form fields, can be read without decrypting.

**Version.** The highest of header and catalog is 1.2 to 1.7 in 241 files and 2.0 in 3; one has no legible header.

### What a signer has to modify

Of the 237 files that are not encrypted and have a catalog:

- `/AcroForm` is missing in 36, direct in the catalog in 139 and a reference in 62, in an object stream for 10 of those.
- `/Fields` is a reference in 6.
- Empty signature fields: 12 files, plus 3 encrypted ones.
- In the 230 that also have a usable chain, `/Annots` of the first page is missing in 53 and a reference in 16, and the page itself is in an object stream in 15.

### Damaged or non-conforming

| Reader | Opens | Fails |
| --- | --- | --- |
| PDFBox strict | 238 | 7 |
| Ours, no rebuild | 239 | 6; it takes the file with a broken header, which PDFBox strict rejects |
| PDFBox lenient | 243 | 2 |
| OpenPDF | 240 | 5: the same 2, the broken header and 2 that need a password; 4 of the 240 were rebuilt |

**Needs a repair (7)**: two unsigned files with `startxref` at 0 and text after `%%EOF`, which no library opens; two whose `startxref` points past the end; one that lost ten bytes; one whose newest section says `/Prev 0` and cuts the chain; one with a broken header. The last five are signed.

**Readable with a small tolerance (10)**:

- In 6 files the offset of an older section points at the line break before `xref`.
- One has table entries that are not 20 bytes.
- One has spaces after `%%EOF`.
- One has an object whose offset is wrong, left by the tampering it tests.
- One has a null `/Encrypt`, to be read as absent.

## Signatures

375 signature dictionaries in 197 files; 48 files have none. 372 hang from a form field our parser reached and one from a field in an encrypted object stream. Of the other two, one is a usage rights signature (`/Perms /UR3`) and one was cut off its field by the attack its file reproduces.

| `/SubFilter` | Signatures | Files | Distinct CMS | What is inside |
| --- | --- | --- | --- | --- |
| `ETSI.CAdES.detached` | 270 | 169 | 239 | 125 with a signature time stamp, 10 with a policy, 6 with a commitment type, 1 with a content time stamp |
| `ETSI.RFC3161` | 71 | 49 | 58 | a time-stamp token |
| `adbe.pkcs7.detached` | 31 | 27 | 31 | 11 with a signing certificate attribute, 7 with a signature time stamp, 2 without signed attributes |
| `adbe.pkcs7.sha1` | 2 | 2 | 2 | the SHA-1 digest as content, no signed attributes |
| `PBAD.PAdES` | 1 | 1 | 1 | Brazilian profile, a CAdES-like CMS |

`adbe.x509.rsa_sha1` does not appear, nor does `/Cert`.

What a reader of them meets:

- **`/Contents`**: always a hexadecimal string, 336 with zero padding. 34 are BER with indefinite length, in 25 files and under every `/SubFilter` but `adbe.pkcs7.sha1`. Three are all zeros: a reserved, never filled signature. One has other bytes after the CMS.
- **`/ByteRange`**: in 369 the gap is exactly the `/Contents` string. Of the other six, one leaves a line break in the gap and the rest are attacks or damage. Five ranges end past the end of the file.
- **`/Type`**: four `ETSI.RFC3161` dictionaries say `/Sig` and one says nothing, so the `/SubFilter` identifies a time stamp better. DSS counts the four as neither signature nor time stamp.
- **`/Filter`**: 13 are not `Adobe.PPKLite`. It names the preferred handler and must not decide whether a signature is read.
- **Attributes forbidden by EN 319 142-1**: 14 of the 239 carry `signing-time` and 2 `cms-algorithm-protection`. Reading cannot be as strict as writing.
- **Several signers**: one CMS has two.
- **Permissions**: DocMDP in 14 files, FieldMDP in 9.

DSS has no list of accepted `/SubFilter` values: anything but `ETSI.RFC3161` is a signature, and only `ETSI.CAdES.detached` can reach a PAdES baseline level.

## Creation cases

`dss-pades` has 350 test source files; the other two modules mostly run its suites again, one per PDF library, and compare drawings. 130 of the 350 are validation. The 211 below create something (a file with several cases counts once, where its main purpose is).

| Group | Files | In scope | Out |
| --- | --- | --- | --- |
| Signing | 96 | 37 | 59 |
| Visible signatures | 24 | by the rFirma decision | 5 of them are B-LT or B-LTA |
| Developer extensions | 21 | 6 | 15 |
| Augmentation | 64 | 11 | 53 |
| Document time stamps | 6 | 0 | 6 |

### In scope for B-B and B-T

- **Algorithms**: RSA PKCS#1 v1.5, RSA-PSS and ECDSA over several digests, SHA-3 among them.
- **Dictionary**: reason, location, contact, signer name, application name, signing time in another time zone.
- **Space**: a large reservation, and one too small, which must fail.
- **Two phases**: the same input gives the same data to sign; data to sign computed before the certificate is known.
- **Optional attributes**: content time stamp with the default and another digest, signature policy, commitment type and claimed roles (DSS sets these two only in its DSA case), signed assertions, and a chain with or without its root.
- **Input**: classic tables, cross-reference streams, linearized, spaces after `%%EOF`, an earlier signature never filled, and input that is not a PDF or is only a digest, which must fail.
- **Several signatures**: B over an already signed file, and two signatures at the same instant that must be told apart.
- **Fields and permissions**: an existing field by name, certification forbidding or limiting changes, and signing a certified file or one with locked fields, refused or allowed according to the lock.
- **B-T, signature time stamp**: directly at signing.
- **B-T, document time stamp**: adding it to a finished B-B, from several TSAs; over a file that already has a DSS dictionary; with the TSA failing; over a file with no signature or that is no PDF, which must fail.
- **Catalog `/Extensions`**: below 1.7 DSS writes none; at 1.7 it writes Adobe's extension level 8, with SHA-2 too.
- **Encrypted** (2 files): right, wrong and missing password, and permissions that forbid signing. In scope only if #132 takes encrypted PDFs.

DSS only adds a **document** time stamp when it augments to T; a signature time stamp is only made while signing. Its tests therefore cannot check a signature time stamp added later to a finished signature.

### Out, by reason

| Reason | Cases |
| --- | --- |
| B-LT and B-LTA | 39 signing files, 5 visible, 3 of extensions and most of augmentation: DSS and VRI dictionaries, revocation sources, archive time stamps. Three use PSS, MGF1 and SHA-3 at B-LTA; the algorithm is covered at B-B. One signs a cross-reference stream file: covered at B-B too |
| DSS internals | 12 signing files: parameter serialization and guards, memory and temporary files, reuse of objects, certificate sources |
| Validation | 3 signing files, and the 130 of validation |
| Algorithms rades lacks | DSA and plain ECDSA (3 signing files); EdDSA (6 of extensions) |
| PDF 2.0 | 3 more of extensions |
| Not an AdES | signing with no certificate in the CMS (2) |
| Time stamp with no signature (PAdES-DTS) | the 6 of document time stamps and 3 of extensions |

## Recommendation

### Reader

Support, all from the first version:

1. Classic tables, cross-reference streams and hybrid files, from the last `startxref` through `/Prev`. In a hybrid, `/XRefStm` is read before `/Prev`; a repeated one is not a loop, a repeated `/Prev` is an error.
2. Object streams, with the newest section winning for each object.
3. `FlateDecode` and the PNG predictors for those two kinds of stream. All five row types, though only one appears: they are a few lines and the writer chooses. Any other filter there is an error that names it, and elsewhere is copied without looking.
4. Any number of revisions. Linearized files need nothing of their own.
5. Tolerance with no guessing: white space before `xref`, table entries of another width, anything blank after `%%EOF`, a null entry as absent.
6. Encryption detected before any object is read, with its own error. Decryption waits for #132.

This opens 230 of the 245: all but the 7 that need a repair and the 8 encrypted. Update with the same kind of section as the newest one.

An unusable chain is an error. rades does not rebuild.

### `/SubFilter`

| Value | Treatment |
| --- | --- |
| `ETSI.CAdES.detached` | read: CMS, attributes, time stamps. Accept BER, padding and the attributes we never write |
| `ETSI.RFC3161` | read as a document time stamp, whatever `/Type` says |
| `adbe.pkcs7.detached` | read the CMS with the same code, reported as what it is and never as PAdES baseline |
| `adbe.pkcs7.sha1`, `adbe.x509.rsa_sha1`, anything else | list with its name, range and raw bytes |

A file with any of them can still be signed: no earlier signature is rejected for its `/SubFilter`, nor lost in silence. A `/Contents` of only zeros is an unfilled signature, not an error of the file.

### Our own cases

Files built by our tests, with `tests/pki` where there is a signature, crossing these axes instead of copying DSS's list:

1. Section kind: table, stream with and without predictor, hybrid, each with one and three revisions; linearized, untouched and updated.
2. Object to modify: catalog, form and page in and out of object streams; `/AcroForm`, `/Fields` and `/Annots` missing, direct and by reference.
3. The in-scope list above at B-B, then the two B-T routes.
4. Sequences: B then B, B then document time stamp, certified then B, and a signature over each foreign `/SubFilter`.
5. One damaged file per reason in the table above, each with its exact error; a `/Prev` loop, a range past the end and an unfilled signature.

For the trial, DSS's files are read from the checkout. The number to beat is 230 opened, with the 15 exceptions named by reason.

### Alternatives rejected

| Alternative | Why not |
| --- | --- |
| Classic tables only, streams later | opens 133 of 245, against 230 with streams |
| Ignore `/XRefStm` in hybrid files | 19 files would lose objects in silence |
| Rebuild damaged files like PDFBox and OpenPDF | it gains 5 files, all signed and damaged. The libraries disagree on two: each finds the signature where the other finds none. An update on top keeps pointing at the broken chain |
| Refuse every departure from the standard | 10 files have harmless ones that PDFBox accepts even in strict mode |
| Read only `ETSI.CAdES.detached` and `ETSI.RFC3161` | 27 files hold `adbe.pkcs7.detached`, and EN 319 142-2 §4 still profiles it. It costs no new decoder |
| Decode `adbe.pkcs7.sha1` and `PBAD.PAdES` too | three signatures, one a SHA-1 scheme with another rule for the digest |
| All stream filters | none is needed to reach a signature |
| Recreate DSS's cases one by one | most repeat a case by library or level, and they leave out what rades can do and DSS cannot, such as a signature time stamp on a finished signature |

## Left for the maintainer

- **PDF 2.0**: the spec excludes it, but DSS signs it and 3 files declare it. The facts do not say whether rades should refuse such a file or sign it under the 1.7 rules.
- **Encrypted PDFs**: 8 files here say it can be tested, not whether it is worth it. That depends on rFirma. Since the corpus needs AES-128, AES-256 and RC4, supporting only AES would cover 7.
- **`/Extensions`**: DSS writes Adobe's level 8 on every signature of a 1.7 file. Whether rades writes it, writes `/ESIC` or nothing is open.

## Sources

- DSS 6.5.1, test PDFs and tests of `dss-pades`, `dss-pades-pdfbox` and `dss-pades-openpdf`. Behaviour read in `dss-pades/src/main`: `PAdESLevelBaselineT` (augmentation to T), `AbstractPDFSignatureService` (signature or time stamp), `PAdESBaselineRequirementsChecker` (`/SubFilter` and level). PDFBox and OpenPDF versions from the root `pom.xml`.
- EN 319 142-1 V1.2.1 and EN 319 142-2 V1.2.1, through [the standards inventory](ades-standards-inventory.md).
- ISO 32000-1 §7.5 (file structure) and §12.8 (signatures), the reference for what counts as well formed.
